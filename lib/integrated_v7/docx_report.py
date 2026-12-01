"""Renderer laporan Nessus ke DOCX — template profesional tanpa tabel.

Seluruh data disajikan dengan paragraf, tab stop, shading, dan border:
sampul, ruang lingkup, ringkasan severity, daftar temuan, detail temuan,
dan daftar host dalam 3 kolom.
"""
from __future__ import annotations

import io

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

from .summary import _compress_ips

SEV_ORDER = ("Critical", "High", "Medium", "Low", "Info")
SEV_HEX = {"Critical": "DC2626", "High": "EA580C", "Medium": "CA8A04",
           "Low": "16A34A", "Info": "0284C7"}
SEV_LABEL_ID = {"Critical": "Kritis", "High": "Tinggi", "Medium": "Sedang", "Low": "Rendah", "Info": "Informasi"}

NAVY = "111111"
ACCENT = "333333"
ACCENT_WEB = "333333"
MUTED = "666666"
LIGHT = "F3F4F6"
SOFT = "F9FAFB"
BORDER = "D1D5DB"
WHITE = "FFFFFF"


def _rgb(hex_color: str) -> RGBColor:
    value = (hex_color or "").lstrip("#")
    if len(value) != 6:
        return RGBColor(100, 116, 139)
    return RGBColor(int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16))


def _plain(value) -> str:
    return "" if value is None else str(value)


def _para_shade(paragraph, fill: str):
    p_pr = paragraph._p.get_or_add_pPr()
    shd = p_pr.first_child_found_in("w:shd")
    if shd is None:
        shd = OxmlElement("w:shd")
        p_pr.append(shd)
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)


def _para_border(paragraph, edge="bottom", color=ACCENT, size="12", space="6"):
    p_pr = paragraph._p.get_or_add_pPr()
    p_bdr = p_pr.first_child_found_in("w:pBdr")
    if p_bdr is None:
        p_bdr = OxmlElement("w:pBdr")
        p_pr.append(p_bdr)
    node = p_bdr.find(qn("w:" + edge))
    if node is None:
        node = OxmlElement("w:" + edge)
        p_bdr.append(node)
    node.set(qn("w:val"), "single")
    node.set(qn("w:sz"), size)
    node.set(qn("w:color"), color)
    node.set(qn("w:space"), space)


def _add_page_field(paragraph):
    run = paragraph.add_run()
    for node in (
        _fld("begin"),
        _instr(" PAGE "),
        _fld("separate"),
        _text("1"),
        _fld("end"),
    ):
        run._r.append(node)
    run.font.size = Pt(8)
    run.font.color.rgb = _rgb(MUTED)


def _fld(kind: str):
    node = OxmlElement("w:fldChar")
    node.set(qn("w:fldCharType"), kind)
    return node


def _instr(text: str):
    node = OxmlElement("w:instrText")
    node.set(qn("xml:space"), "preserve")
    node.text = text
    return node


def _text(text: str):
    node = OxmlElement("w:t")
    node.text = text
    return node


def _setup_styles(doc):
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10)
    normal.font.color.rgb = _rgb(NAVY)
    normal.paragraph_format.space_after = Pt(4)
    normal.paragraph_format.line_spacing = 1.15

    for name, size, color, before, after in (
        ("Heading 1", 15, NAVY, 16, 8),
        ("Heading 2", 12, ACCENT, 12, 6),
        ("Heading 3", 10.5, NAVY, 10, 4),
    ):
        style = styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = _rgb(color)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True


def _setup_page(doc, name: str):
    section = doc.sections[0]
    section.different_first_page_header_footer = True
    section.top_margin = Cm(1.8)
    section.bottom_margin = Cm(1.7)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)

    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = header.add_run("NESSUS REPORT  ·  %s" % _plain(name)[:70].upper())
    run.font.size = Pt(8)
    run.font.color.rgb = _rgb(MUTED)
    _para_border(header, "bottom", BORDER, "4", "4")

    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = footer.add_run("New Nessus Report Integrated Edition  ·  Halaman ")
    run.font.size = Pt(8)
    run.font.color.rgb = _rgb(MUTED)
    _add_page_field(footer)


def _band(doc, text: str, size: int, color: str, bold: bool = False,
          after: int = 0, before: int = 0):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(before)
    p.paragraph_format.space_after = Pt(after)
    p.paragraph_format.left_indent = Cm(0.5)
    p.paragraph_format.right_indent = Cm(0.5)
    _para_shade(p, NAVY)
    run = p.add_run(_plain(text))
    run.font.name = "Calibri"
    run.font.size = Pt(size)
    run.bold = bold
    run.font.color.rgb = _rgb(color)
    return p


def _cover(doc, client: str, generated: str, version: str):
    """Sampul hitam-putih satu halaman penuh, tanpa header/footer."""
    for _ in range(7):
        spacer = doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(0)

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title.paragraph_format.space_after = Pt(10)
    run = title.add_run("Vulnerability Assesment Report")
    run.font.name = "Calibri"
    run.font.size = Pt(28)
    run.bold = True
    run.font.color.rgb = _rgb(NAVY)
    _para_border(title, "bottom", BORDER, "8", "10")

    client_p = doc.add_paragraph()
    client_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    client_p.paragraph_format.space_before = Pt(12)
    client_p.paragraph_format.space_after = Pt(4)
    run = client_p.add_run(_plain(client))
    run.font.name = "Calibri"
    run.font.size = Pt(15)
    run.font.color.rgb = _rgb("333333")

    detail = doc.add_paragraph()
    detail.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = detail.add_run("%s   ·   %s" % (_plain(generated), _plain(version)))
    run.font.name = "Calibri"
    run.font.size = Pt(10)
    run.font.color.rgb = _rgb(MUTED)

    company = doc.add_paragraph()
    company.paragraph_format.space_before = Pt(260)
    company.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = company.add_run("securxccess")
    run.font.name = "Calibri"
    run.font.size = Pt(14)
    run.bold = True
    run.font.color.rgb = _rgb(NAVY)

    doc.add_page_break()


def _section(doc, text: str, color: str = ACCENT, level: int = 1):
    p = doc.add_paragraph(style="Heading %d" % level)
    p.add_run(text)
    _para_border(p, "left", color, "18", "8")
    _para_shade(p, SOFT)
    return p


def _callout(doc, text: str):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.3)
    p.paragraph_format.right_indent = Cm(0.3)
    _para_shade(p, LIGHT)
    _para_border(p, "left", ACCENT, "18", "8")
    run = p.add_run(_plain(text))
    run.font.size = Pt(9.5)
    run.font.color.rgb = _rgb(NAVY)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


def _row(doc, values: list[str], stops: list[float] | None = None,
         header: bool = False, shade: str | None = None,
         colors: dict | None = None, size: float = 9, bold: bool = False):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.left_indent = Cm(0.2)
    if stops:
        p.paragraph_format.tab_stops.clear_all()
        for pos in stops:
            p.paragraph_format.tab_stops.add_tab_stop(Cm(pos))
    colors = colors or {}
    for i, value in enumerate(values):
        if i:
            p.add_run("\t")
        run = p.add_run(_plain(value))
        run.font.name = "Calibri"
        run.font.size = Pt(size)
        run.bold = header or bold
        if header:
            run.font.color.rgb = _rgb(WHITE)
        else:
            run.font.color.rgb = _rgb(colors.get(i, NAVY))
    if header:
        _para_shade(p, ACCENT)
        _para_border(p, "bottom", ACCENT, "8", "2")
    elif shade:
        _para_shade(p, shade)
    return p


def _meta(doc, label: str, value: str):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.left_indent = Cm(0.2)
    run = p.add_run(label + "  —  ")
    run.bold = True
    run.font.size = Pt(9)
    run.font.color.rgb = _rgb(MUTED)
    run = p.add_run(_plain(value))
    run.font.size = Pt(9)
    run.font.color.rgb = _rgb(NAVY)


def _field(doc, label: str, value: str, color: str = ACCENT):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.left_indent = Cm(0.3)
    _para_border(p, "left", color, "8", "6")
    run = p.add_run(label + "  ")
    run.bold = True
    run.font.size = Pt(9)
    run.font.color.rgb = _rgb(MUTED)
    run = p.add_run(_plain(value))
    run.font.size = Pt(9)
    run.font.color.rgb = _rgb(NAVY)


def _toc(doc):
    """Daftar isi statis berurutan sesuai bab dalam dokumen."""
    _section(doc, "Daftar Isi")
    entries = [
        ("1. Ruang Lingkup", 0),
        ("Daftar Host (Ruang Lingkup)", 1),
        ("2. Ringkasan Temuan", 0),
        ("2.1 Infrastruktur", 1),
        ("2.2 Aplikasi Web", 1),
        ("3. Daftar Temuan & Detail Temuan", 0),
        ("3.1 Infrastruktur", 1),
        ("3.2 Aplikasi Web", 1),
    ]
    for label, level in entries:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(5 if level == 0 else 3)
        p.paragraph_format.left_indent = Cm(0.4 + level * 0.8)
        run = p.add_run(label)
        run.font.size = Pt(10 if level == 0 else 9.5)
        run.bold = level == 0
        run.font.color.rgb = _rgb(NAVY if level == 0 else MUTED)
        p.paragraph_format.tab_stops.add_tab_stop(Cm(16.5))
        leader = p.add_run("\t")
        leader.font.size = Pt(8)
        leader.font.color.rgb = _rgb(BORDER)
    note = doc.add_paragraph()
    note.paragraph_format.space_before = Pt(10)
    run = note.add_run("Daftar isi mengikuti urutan bab dalam laporan ini.")
    run.font.size = Pt(8)
    run.font.color.rgb = _rgb(MUTED)
    doc.add_page_break()


def render_docx(split: dict, details_infra: list[dict] | None = None,
                details_web: list[dict] | None = None) -> bytes:
    """Buat file .docx dari split ringkasan + daftar detail temuan."""
    doc = Document()
    _setup_styles(doc)

    name = split.get("report_name") or "Laporan Nessus"
    generated = split.get("generated_at") or "-"
    counts = split.get("counts") or {}
    infra = split.get("infra") or {}
    web = split.get("web") or {}
    scope = infra.get("scan") or {}

    client = (split.get("client") or scope.get("client") or name)
    version = split.get("version") or scope.get("version") or "v7"
    _setup_page(doc, name)
    _cover(doc, client, generated, version)
    _toc(doc)

    # 1. Ruang Lingkup
    _section(doc, "1. Ruang Lingkup")
    scope_hosts_raw = sorted({str(h).strip() for h in (split.get("scope_hosts") or [])
                              if str(h).strip()})
    target_hosts = sorted({str(h).strip() for h in (split.get("target_hosts") or [])
                           if str(h).strip()}) or scope_hosts_raw
    target_text = ", ".join(_compress_ips(target_hosts)[:300])
    _meta(doc, "Nama laporan", name)
    _meta(doc, "Target", target_text or "-")
    _meta(doc, "Jumlah host (ruang lingkup)", _plain(scope.get("host_count", 0)))
    _meta(doc, "Host terdampak", "%s (infra) · %s (web)" % (
        (infra.get("totals") or {}).get("unique_hosts", 0),
        (web.get("totals") or {}).get("unique_hosts", 0)))
    _meta(doc, "Waktu scan", _plain(scope.get("scanned_at") or "Tidak tercatat pada data scan"))

    if scope_hosts_raw:
        _section(doc, "Daftar Host (Ruang Lingkup)", level=2)
        _row(doc, ["IP", "IP", "IP"], stops=[5.7, 11.4], header=True)
        shown = scope_hosts_raw[:1500]
        for i in range(0, len(shown), 3):
            chunk = shown[i:i + 3]
            while len(chunk) < 3:
                chunk.append("")
            _row(doc, chunk, stops=[5.7, 11.4], size=8.5,
                 shade=SOFT if (i // 3) % 2 else None)
        if len(scope_hosts_raw) > len(shown):
            p = doc.add_paragraph()
            run = p.add_run("Menampilkan 1500 IP pertama dari %d." % len(scope_hosts_raw))
            run.font.size = Pt(8)
            run.font.color.rgb = _rgb(MUTED)

    # 2. Ringkasan Temuan
    _section(doc, "2. Ringkasan Temuan")
    _callout(doc, infra.get("executive_summary") or "")
    for number, (label, summary, color) in enumerate((
        ("Infrastruktur", infra, ACCENT),
        ("Aplikasi Web", web, ACCENT_WEB),
    ), 1):
        _section(doc, "2.%d %s" % (number, label), color=color, level=2)
        counts_sev = summary.get("severity_counts") or {}
        hosts_sev = summary.get("severity_hosts") or {}
        _row(doc, ["Tingkat Keparahan", "Jumlah Temuan", "Host Terdampak"],
             stops=[6.5, 11.5], header=True)
        for idx, severity in enumerate(SEV_ORDER):
            _row(doc, [SEV_LABEL_ID.get(severity, severity), _plain(counts_sev.get(severity, 0)),
                       _plain(hosts_sev.get(severity, 0))],
                 stops=[6.5, 11.5], shade=SOFT if idx % 2 else None,
                 colors={0: SEV_HEX.get(severity, MUTED)}, bold=True)

    # 3. Daftar Temuan & Detail Temuan
    _section(doc, "3. Daftar Temuan & Detail Temuan")
    for number, (label, summary, details, color) in enumerate((
        ("Infrastruktur", infra, details_infra or [], ACCENT),
        ("Aplikasi Web", web, details_web or [], ACCENT_WEB),
    ), 1):
        _section(doc, "3.%d %s" % (number, label), color=color, level=2)
        findings = (summary.get("top_findings") or []) + (summary.get("other_findings") or [])
        _row(doc, ["No", "Nama Plugin Nessus", "Tingkat Keparahan", "Host", "Temuan Rulebook"],
             stops=[1.0, 9.5, 12.5, 14.0], header=True)
        rows = findings or [{"plugin_name": "Tidak ada finding.", "severity": "",
                             "host_count": 0, "finding_name_en": ""}]
        for idx, finding in enumerate(rows):
            plugin_name = _plain(finding.get("plugin_name"))
            if len(plugin_name) > 72:
                plugin_name = plugin_name[:69] + "..."
            severity_raw = _plain(finding.get("severity"))
            severity = SEV_LABEL_ID.get(severity_raw, severity_raw)
            _row(doc, [idx + 1 if findings else "-", plugin_name, severity,
                       _plain(finding.get("host_count", 0)),
                       _plain(finding.get("finding_name_id") or finding.get("finding_name_en") or "-")],
                 stops=[1.0, 9.5, 12.5, 14.0], size=8.5,
                 shade=SOFT if idx % 2 else None,
                 colors={2: SEV_HEX.get(severity_raw, MUTED)})

        for index, detail in enumerate(details, 1):
            plugin = detail.get("plugin") or {}
            p = doc.add_paragraph(style="Heading 3")
            run = p.add_run("%d. %s" % (index, _plain(plugin.get("plugin_name"))))
            run.font.color.rgb = _rgb(color)
            small = p.add_run("   ·   Plugin %s" % _plain(plugin.get("plugin_id")))
            small.bold = False
            small.font.size = Pt(8.5)
            small.font.color.rgb = _rgb(MUTED)
            _para_border(p, "bottom", BORDER, "4", "3")
            for item in (detail.get("fields") or {}).values():
                _field(doc, item.get("label", ""), item.get("value", ""), color)

    p = doc.add_paragraph()
    run = p.add_run("Dibuat oleh New Nessus Report Integrated Edition · %s" % generated)
    run.font.size = Pt(8)
    run.font.color.rgb = _rgb(MUTED)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER

    stream = io.BytesIO()
    doc.save(stream)
    return stream.getvalue()
