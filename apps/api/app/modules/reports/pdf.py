from __future__ import annotations

import html
import io
import re
import unicodedata
from typing import Any

from reportlab.lib import colors  # type: ignore[import-untyped]
from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # type: ignore[import-untyped]
from reportlab.lib.units import mm  # type: ignore[import-untyped]
from reportlab.platypus import (  # type: ignore[import-untyped]
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

MAX_FIELD_CHARS = 2000
MAX_EVIDENCE_CHARS = 500
MAX_FINDINGS = 500
MAX_CHECKS = 13

# Control chars (except tab/newline) and bidi/format chars that can spoof text.
_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069\u206a-\u206f]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def safe_text(value: object, *, max_chars: int = MAX_FIELD_CHARS) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL_RE.sub("", text)
    text = _BIDI_RE.sub("", text)
    # Replace chars the built-in Helvetica font cannot draw reliably.
    cleaned: list[str] = []
    for ch in text:
        if ch in ("\n", "\t"):
            cleaned.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat.startswith("C"):
            continue
        code = ord(ch)
        # Basic Latin + Latin-1 supplement are safe for built-in fonts.
        if code <= 0xFF:
            cleaned.append(ch)
        else:
            cleaned.append("?")
    out = "".join(cleaned)
    if len(out) > max_chars:
        out = out[: max_chars - 3] + "..."
    return out


def safe_markup(value: object, *, max_chars: int = MAX_FIELD_CHARS) -> str:
    # Escape markup chars first, then break very long unbroken tokens to avoid LayoutError.
    escaped = html.escape(safe_text(value, max_chars=max_chars), quote=True)
    # Insert soft break opportunities in long unbroken runs.
    parts: list[str] = []
    run = 0
    for ch in escaped:
        parts.append(ch)
        if ch.isspace():
            run = 0
        else:
            run += 1
            if run >= 40:
                parts.append("<wbr/>")
                run = 0
    # ReportLab Paragraph doesn't support <wbr/>; use zero-width space entity-like char.
    # Replace our marker with a plain space? Better use a hair space break via <font> not needed.
    # Fallback: insert a normal space in very long runs.
    return escaped.replace("<wbr/>", " ")


def _para_style(name: str, parent: ParagraphStyle, **kw: Any) -> ParagraphStyle:
    base = dict(
        wordWrap="CJK",
        splitLongWords=1,
        allowWidows=1,
        allowOrphans=1,
        leading=parent.leading,
    )
    base.update(kw)
    return ParagraphStyle(name, parent=parent, **base)


def build_report_pdf(snapshot: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Hammad CyberShield Report",
        author="Hammad CyberShield",
    )
    styles = getSampleStyleSheet()
    normal = _para_style("SafeNormal", styles["Normal"], fontSize=9, leading=12)
    small = _para_style(
        "SafeSmall", styles["Normal"], fontSize=8, leading=10, textColor=colors.HexColor("#444444")
    )
    title = _para_style("SafeTitle", styles["Title"], fontSize=16, leading=20, spaceAfter=8)
    heading = _para_style(
        "SafeHeading", styles["Heading2"], fontSize=12, leading=14, spaceBefore=8, spaceAfter=4
    )
    heading3 = _para_style(
        "SafeHeading3", styles["Heading3"], fontSize=10, leading=12, spaceBefore=6, spaceAfter=2
    )

    story: list[Any] = []
    project_raw = snapshot.get("project")
    project: dict[str, Any] = project_raw if isinstance(project_raw, dict) else {}
    scan_raw = snapshot.get("scan")
    scan: dict[str, Any] = scan_raw if isinstance(scan_raw, dict) else {}
    counts_raw = snapshot.get("severity_counts")
    counts: dict[str, Any] = counts_raw if isinstance(counts_raw, dict) else {}
    checks_raw = snapshot.get("checks")
    checks_list: list[Any] = checks_raw if isinstance(checks_raw, list) else []
    findings_raw = snapshot.get("findings")
    findings_list: list[Any] = findings_raw if isinstance(findings_raw, list) else []

    story.append(Paragraph("Hammad CyberShield Scan Report", title))
    story.append(
        Paragraph(
            "Disclaimer: This report reflects passive, non-intrusive checks only. "
        "It is not a penetration test and does not prove absence of vulnerabilities.",
            small,
        )
    )
    story.append(Spacer(1, 4 * mm))

    story.append(Paragraph("Summary", heading))
    meta_rows = [
        ["Project name", safe_markup(project.get("name", ""))],
        ["Domain", safe_markup(project.get("domain", ""))],
        ["Scan path", safe_markup(scan.get("path", ""))],
        ["Scan status", safe_markup(scan.get("status", ""))],
        ["Created at", safe_markup(scan.get("created_at", ""))],
        ["Started at", safe_markup(scan.get("started_at", ""))],
        ["Finished at", safe_markup(scan.get("finished_at", ""))],
        ["Report created at", safe_markup(snapshot.get("created_at", ""))],
    ]
    table = Table(
        [
            [Paragraph(f"<b>{html.escape(k)}</b>", normal), Paragraph(v, normal)]
            for k, v in meta_rows
        ],
        colWidths=[45 * mm, 125 * mm],
    )
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#999999")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f5f5f5")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("PADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(table)

    story.append(Paragraph("Severity counts", heading))
    sev_rows = [["Severity", "Count"]]
    for sev in ["critical", "high", "medium", "low", "info"]:
        sev_rows.append([sev.capitalize(), safe_markup(counts.get(sev, 0), max_chars=20)])
    sev_table = Table(sev_rows, colWidths=[45 * mm, 25 * mm])
    sev_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#999999")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("PADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(sev_table)

    story.append(Paragraph("Check outcomes (13 passive checks)", heading))
    check_rows = [["Check ID", "Outcome"]]
    for item in checks_list[:MAX_CHECKS]:
        if not isinstance(item, dict):
            continue
        check_rows.append(
            [
                safe_markup(item.get("check_id", ""), max_chars=30),
                safe_markup(item.get("outcome", ""), max_chars=20),
            ]
        )
    if len(check_rows) == 1:
        check_rows.append(["-", "No check data"])
    check_table = Table(check_rows, colWidths=[40 * mm, 40 * mm])
    check_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#999999")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("PADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(check_table)

    story.append(Paragraph("Findings", heading))
    if not findings_list:
        story.append(Paragraph("No findings were recorded for this scan.", normal))
    for i, f in enumerate(findings_list[:MAX_FINDINGS], start=1):
        if not isinstance(f, dict):
            continue
        heading_text = (
            f"<b>{i}. {safe_markup(f.get('check_id', ''))}</b> - "
            f"{safe_markup(f.get('title', ''))}"
        )
        story.append(Paragraph(heading_text, heading3))
        detail_rows = [
            ["Severity", safe_markup(f.get("severity", ""))],
            ["Category", safe_markup(f.get("category", ""))],
            ["Confidence", safe_markup(f.get("confidence", ""))],
            ["Status", safe_markup(f.get("status", ""))],
            ["Endpoint", safe_markup(f.get("endpoint", ""))],
            ["Subject", safe_markup(f.get("subject", ""))],
            ["Remediation", safe_markup(f.get("remediation", ""), max_chars=MAX_FIELD_CHARS)],
            ["Evidence", safe_markup(f.get("evidence", ""), max_chars=MAX_EVIDENCE_CHARS)],
        ]
        dtable = Table(
            [
                [Paragraph(f"<b>{html.escape(k)}</b>", small), Paragraph(v, small)]
                for k, v in detail_rows
            ],
            colWidths=[30 * mm, 140 * mm],
        )
        dtable.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#fafafa")),
                    ("PADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        story.append(dtable)
        story.append(Spacer(1, 2 * mm))

    if len(findings_list) > MAX_FINDINGS:
        story.append(
            Paragraph(f"Only the first {MAX_FINDINGS} findings are included in this PDF.", small)
        )

    doc.build(story)
    return buf.getvalue()
