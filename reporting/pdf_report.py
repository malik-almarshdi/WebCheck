"""PDF report generation with ReportLab."""
from __future__ import annotations

import os
import re
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.fonts import addMapping
from reportlab.platypus import (CondPageBreak, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

try:
    from version import __version__
except ImportError:  # pragma: no cover - when used outside the app
    __version__ = "1.0.0"

FONT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts")


def _register_fonts() -> tuple[str, str]:
    """Use bundled DejaVu Sans (wide Unicode coverage incl. Arabic, Cyrillic, Greek);
    fall back to the built-in Helvetica if the font files are missing."""
    regular = os.path.join(FONT_DIR, "DejaVuSans.ttf")
    bold = os.path.join(FONT_DIR, "DejaVuSans-Bold.ttf")
    try:
        if "WC-Sans" not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont("WC-Sans", regular))
            pdfmetrics.registerFont(TTFont("WC-Sans-Bold", bold))
            addMapping("WC-Sans", 0, 0, "WC-Sans")
            addMapping("WC-Sans", 1, 0, "WC-Sans-Bold")
            addMapping("WC-Sans", 0, 1, "WC-Sans")
            addMapping("WC-Sans", 1, 1, "WC-Sans-Bold")
            for b in (0, 1):
                for i in (0, 1):
                    addMapping("WC-Sans-Bold", b, i, "WC-Sans-Bold")
        return "WC-Sans", "WC-Sans-Bold"
    except Exception:  # missing/corrupt font file
        return "Helvetica", "Helvetica-Bold"


FONT, FONT_BOLD = _register_fonts()

_RTL_RE = re.compile(r"[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF]")


def _visual(text) -> str:
    """Prepare text for ReportLab, which has no bidi/shaping support.

    Arabic is reshaped into its joined letter forms and right-to-left runs are
    reordered for display. Pure left-to-right text is returned unchanged.
    """
    text = str(text if text is not None else "")
    if not _RTL_RE.search(text):
        return text
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
        # Base direction stays left-to-right: the report is English, so only the
        # Arabic/Hebrew runs inside a line are reversed, not the whole line.
        return get_display(arabic_reshaper.reshape(text), base_dir="L")
    except Exception:  # optional dependencies missing: show logical order
        return text


def _t(text) -> str:
    """Escape + bidi-process untrusted text for use inside Paragraph markup."""
    return escape(_visual(text))


NAVY = colors.HexColor("#0B1430")
BLUE = colors.HexColor("#3B82F6")
INK = colors.HexColor("#1E293B")
MUTED = colors.HexColor("#64748B")
LINE = colors.HexColor("#E2E8F0")
ZEBRA = colors.HexColor("#F8FAFC")

SEV_COLORS = {
    "critical": colors.HexColor("#DC2626"),
    "high": colors.HexColor("#EA580C"),
    "medium": colors.HexColor("#D97706"),
    "low": colors.HexColor("#2563EB"),
    "info": colors.HexColor("#64748B"),
}
SEV_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
STATUS_COLORS = {"passed": colors.HexColor("#16A34A"), "failed": colors.HexColor("#DC2626"),
                 "warning": colors.HexColor("#D97706"), "skipped": MUTED}

DISCLAIMER = (
    "WebCheck performs non-destructive website quality and security checks: availability, links, images, "
    "on-page metadata, security headers and, when configured, safe security probes, isolated-browser checks, "
    "API contract tests and a front-end component audit. It is not a complete security audit or penetration "
    "test. Indicators marked 'partial' need confirmation by a person. Testing practices aligned with ISTQB "
    "principles and OWASP security guidance; WebCheck is not certified by ISTQB or OWASP."
)


def _styles():
    ss = getSampleStyleSheet()
    s = {
        "title": ParagraphStyle("t", parent=ss["Title"], fontName=FONT_BOLD, fontSize=22,
                                textColor=colors.white, alignment=TA_LEFT, leading=26),
        "subtitle": ParagraphStyle("st", parent=ss["Normal"], fontName=FONT, fontSize=10, textColor=colors.HexColor("#BFDBFE")),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontName=FONT_BOLD, fontSize=14,
                             textColor=NAVY, spaceBefore=12, spaceAfter=6),
        "h3": ParagraphStyle("h3", parent=ss["Heading3"], fontName=FONT_BOLD, fontSize=11,
                             textColor=INK, spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontName=FONT, fontSize=9.5, leading=13, textColor=INK),
        "small": ParagraphStyle("s", parent=ss["Normal"], fontName=FONT, fontSize=8, leading=10.5, textColor=INK),
        "muted": ParagraphStyle("m", parent=ss["Normal"], fontName=FONT, fontSize=8, leading=10.5, textColor=MUTED),
        "cell_bold": ParagraphStyle("cb", parent=ss["Normal"], fontName=FONT_BOLD, fontSize=8,
                                    leading=10.5, textColor=INK),
        "stat_num": ParagraphStyle("sn", parent=ss["Normal"], fontName=FONT_BOLD, fontSize=18,
                                   leading=22, textColor=NAVY),
        "stat_lbl": ParagraphStyle("sl", parent=ss["Normal"], fontName=FONT, fontSize=7.5, leading=9, textColor=MUTED),
    }
    return s


def _p(text, style):
    return Paragraph(_t(text), style)


def _url(text, style, limit=110):
    t = str(text or "")
    if len(t) > limit:
        t = t[: limit - 1] + "…"
    # ReportLab splits over-long words (splitLongWords) so long URLs wrap in cells
    return Paragraph(_t(t), style)


def _fmt_dt(iso: str) -> str:
    try:
        dt = datetime.fromisoformat(iso)
        return dt.strftime("%d %b %Y, %H:%M:%S UTC")
    except (TypeError, ValueError):
        return str(iso)


def _header_footer(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setFillColor(NAVY)
    canvas.rect(0, h - 12 * mm, w, 12 * mm, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont(FONT_BOLD, 10)
    canvas.drawString(18 * mm, h - 8 * mm, "WebCheck")
    canvas.setFont(FONT, 8)
    canvas.setFillColor(colors.HexColor("#BFDBFE"))
    canvas.drawRightString(w - 18 * mm, h - 8 * mm, "Website Quality Report")
    canvas.setFillColor(MUTED)
    canvas.setFont(FONT, 7.5)
    canvas.drawString(18 * mm, 10 * mm, f"WebCheck {__version__} · Basic quality checks — not a complete security audit.")
    canvas.drawRightString(w - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _cover(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setFillColor(NAVY)
    canvas.rect(0, h - 70 * mm, w, 70 * mm, fill=1, stroke=0)
    canvas.setFillColor(BLUE)
    canvas.rect(0, h - 71.5 * mm, w, 1.5 * mm, fill=1, stroke=0)
    canvas.setFillColor(MUTED)
    canvas.setFont(FONT, 7.5)
    canvas.drawString(18 * mm, 10 * mm, f"WebCheck {__version__} · Basic quality checks — not a complete security audit.")
    canvas.drawRightString(w - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _recommendations(findings: list[dict]) -> list[tuple[str, str, str, int]]:
    """Unique (severity, issue_type, solution, count) ordered by severity, excluding info."""
    order = ["critical", "high", "medium", "low"]
    grouped: dict = {}
    for f in findings:
        if f["severity"] == "info":
            continue
        key = (f["severity"], f["issue_type"])
        if key not in grouped:
            grouped[key] = [f["solution"], 0]
        grouped[key][1] += 1
    items = [(sev, issue, sol, n) for (sev, issue), (sol, n) in grouped.items()]
    items.sort(key=lambda x: (order.index(x[0]), -x[3]))
    return items


def generate_pdf(result: dict, output_path, *, changes=None, reviews=None, evidence=None, org_name=None,
                 scan_id=None, brand=None):
    """Render ``result`` to a PDF. ``output_path`` may be a file path or a binary file object.

    Phase 9: with the scan's comparison, reviews and evidence (all optional) the report adds an executive
    summary, scope and method, test coverage with automation levels, the comparison and retest outcome, the
    evidence index and limitations."""
    from reporting.context import report_context
    ctx = report_context(result, changes=changes, reviews=reviews, evidence=evidence, org_name=org_name,
                         scan_id=scan_id, brand=brand)
    if isinstance(output_path, (str, os.PathLike)):
        os.makedirs(os.path.dirname(os.fspath(output_path)) or ".", exist_ok=True)
    s = _styles()
    doc = SimpleDocTemplate(output_path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=20 * mm, bottomMargin=18 * mm,
                            title=f"{ctx['product']} Website Quality Report", author=ctx["product"])
    summary = result["summary"]
    avail = result["availability"]
    story = []

    # ---- Cover block ---------------------------------------------------------------
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(escape(ctx["product"]) + (f" · {escape(ctx['tagline'])}" if ctx.get("tagline") else ""),
                           s["subtitle"]))
    story.append(Paragraph("Website Quality Report", s["title"]))
    story.append(Spacer(1, 3 * mm))
    story.append(_url(result["target_url"], ParagraphStyle("cu", parent=s["subtitle"], fontSize=12,
                                                            textColor=colors.white, leading=15)))
    story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(f"Scanned {escape(_fmt_dt(result['started_at']))}"
                           + (f" · Prepared for {escape(org_name)}" if org_name else ""), s["subtitle"]))
    story.append(Spacer(1, 24 * mm))

    # ---- Executive summary (Phase 9) ---------------------------------------------------
    story.append(Paragraph("Executive summary", s["h2"]))
    story.append(Paragraph(f"<b>Overall risk: {escape(ctx['rating'])}</b> — {escape(ctx['rating_text'])}", s["body"]))
    if ctx["top"]:
        story.append(Paragraph("Most important issues:", s["h3"]))
        for f in ctx["top"]:
            story.append(Paragraph(f"• <b>{escape(SEV_LABELS.get(f['severity'], f['severity']))}</b> "
                                   f"{escape(f['issue_type'])} — {_t(_short(f['url'], 90))}", s["small"]))
    ext = ctx["extended"]
    scope = []
    b = ext.get("browser")
    scope.append(["Browser", (f"Isolated browser, {b.get('pages')} page(s); egress refused: "
                              f"{(b.get('egress') or {}).get('refused', 0)}") if b and b.get("ran")
                  else (f"Not run — {b.get('reason')}" if b else "Not requested")])
    cr = ext.get("credential")
    scope.append(["Authentication", (f"{cr['kind'].replace('_', ' ')} credential from the vault (values never "
                                     "recorded)") if cr and cr.get("opened") else
                  ("Credential could not be opened" if cr else "Unauthenticated")])
    api = ext.get("api")
    api_text = "Not configured"
    if api:
        api_text = f"{api['requests']} request(s)"
        if "operations_documented" in api:
            api_text += (f"; {api['operations_executed']} of {api['operations_documented']} documented "
                         "operation(s) executed")
        api_text += f"; {api.get('skipped_unsafe', 0)} data-changing operation(s) not run"
        if api.get("unsafe_allowed"):
            api_text += "; data-changing tests allowed"
        not_run = [o for o in api.get("operations") or [] if not o.get("executed")]
        if not_run:
            api_text += ". Not executed: " + "; ".join(
                f"{o.get('operation')} ({o.get('reason')})" for o in not_run[:25]) + \
                (f"; and {len(not_run) - 25} more" if len(not_run) > 25 else "")
    scope.append(["API", api_text])
    scope.append(["Method", ctx["methodology"]])
    sct = Table([[_p(a, s["cell_bold"]), _p(v, s["small"])] for a, v in scope], colWidths=[35 * mm, None])
    sct.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(Paragraph("Scope and method", s["h3"]))
    story.append(sct)

    # ---- Scan summary ----------------------------------------------------------------
    story.append(Paragraph("Scan summary", s["h2"]))
    status_text = avail.get("state_label") or ("Reachable" if result["site_reachable"] else "Unreachable")
    code = avail.get("status_code")
    rt = avail.get("response_time_ms")
    info_rows = [
        ["Website URL", _url(result["target_url"], s["small"])],
        ["Final URL", _url(result.get("final_url"), s["small"])],
        ["Scan started", _p(_fmt_dt(result["started_at"]), s["small"])],
        ["Scan duration", _p(f"{result['duration_s']} seconds", s["small"])],
        ["Availability", _p(f"{status_text}" + (f" — HTTP {code}" if code else "")
                            + (f" — {rt:.0f} ms" if rt else "")
                            + (f" — {avail['error']}" if avail.get("error") else "")
                            + ((f" — woke up after {avail['wake_wait_s']:.0f}s" if avail.get("state") == "available"
                                else f" — WebCheck waited {avail['wake_wait_s']:.0f}s for it to wake up")
                               if avail.get("wake_wait_s") else ""),
                            s["small"])],
        ["Scan limits", _p(f"Up to {result['options']['max_pages']} pages, depth {result['options']['max_depth']}",
                           s["small"])],
    ]
    attempts = avail.get("attempts") or []
    if len(attempts) > 1:
        timeline = " → ".join(
            f"#{t['attempt']} {('HTTP ' + str(t['status'])) if t.get('status') else (t.get('error_kind') or 'error')}"
            f" @{t.get('at_s', 0)}s" for t in attempts)
        info_rows.append(["Request timeline", _p(timeline, s["small"])])
    if avail.get("hosting_signal"):
        hs = avail["hosting_signal"]
        info_rows.append(["Hosting signal", _p(f"{hs['provider']}: {hs['label']} ({hs['evidence']})", s["small"])])
    if result.get("cancelled"):
        info_rows.append(["Note", _p("The scan was cancelled before completion; results are partial.", s["small"])])
    if result.get("timed_out"):
        info_rows.append(["Note", _p("The scan reached its time limit; results are partial.", s["small"])])
    t = Table([[_p(a, s["cell_bold"]), b] for a, b in info_rows], colWidths=[35 * mm, None])
    t.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)

    # ---- Statistics --------------------------------------------------------------------
    story.append(Paragraph("Statistics", s["h2"]))
    stats = [
        ("Pages scanned", summary["pages_scanned"]),
        ("Links checked", summary["links_checked"]),
        ("Images checked", summary["images_checked"]),
        ("Issues found", summary["total_issues"]),
        ("Passed checks", summary["passed_checks"]),
        ("Failed checks", summary["failed_checks"]),
        ("Warnings", summary["warning_checks"]),
        ("Requests made", summary.get("requests_made", "—")),
    ]
    cells = [[Paragraph(str(v), s["stat_num"]), Paragraph(escape(k.upper()), s["stat_lbl"])] for k, v in stats]
    grid = []
    for i in range(0, len(cells), 4):
        row = []
        for c in cells[i:i + 4]:
            inner = Table([[c[0]], [c[1]]], colWidths=[39 * mm])
            inner.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0)]))
            row.append(inner)
        grid.append(row)
    g = Table(grid, colWidths=[43.5 * mm] * 4)
    g.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
        ("BACKGROUND", (0, 0), (-1, -1), ZEBRA),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(g)
    story.append(Spacer(1, 4 * mm))

    # Severity breakdown
    sc = summary["severity_counts"]
    sev_row_h = [_p(SEV_LABELS[k], ParagraphStyle("sh", parent=s["cell_bold"], textColor=colors.white))
                 for k in SEV_LABELS]
    sev_row_v = [Paragraph(f"<b>{sc.get(k, 0)}</b>", s["body"]) for k in SEV_LABELS]
    st = Table([sev_row_h, sev_row_v], colWidths=[34.8 * mm] * 5)
    style = [("BOX", (0, 0), (-1, -1), 0.5, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.5, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]
    for i, k in enumerate(SEV_LABELS):
        style.append(("BACKGROUND", (i, 0), (i, 0), SEV_COLORS[k]))
    st.setStyle(TableStyle(style))
    story.append(KeepTogether([Paragraph("Findings by severity", s["h3"]), st]))

    # Checks overview
    story.append(Paragraph("Checks overview", s["h2"]))
    rows = [[_p("Check", s["cell_bold"]), _p("Category", s["cell_bold"]), _p("Result", s["cell_bold"]),
             _p("Details", s["cell_bold"])]]
    style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")),
             ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for c in result["checks"]:
        color = STATUS_COLORS.get(c["status"], MUTED)
        rows.append([_p(c["name"], s["small"]), _p(c["category"], s["small"]),
                     Paragraph(f'<font color="{color.hexval()}"><b>{escape(c["status"].title())}</b></font>', s["small"]),
                     _p(c["summary"], s["small"])])
    ct = Table(rows, colWidths=[48 * mm, 27 * mm, 20 * mm, None], repeatRows=1)
    ct.setStyle(TableStyle(style))
    story.append(ct)

    # ---- Test coverage (Phase 7/9) ---------------------------------------------------------
    story.append(CondPageBreak(50 * mm))
    story.append(Paragraph("Test coverage", s["h2"]))
    cc = ctx["coverage_counts"]
    story.append(Paragraph(f"{cc['automated']} automated, {cc['partial']} partial (indicators a person confirms), "
                           f"{cc['manual']} manual (listed, not decided automatically).", s["muted"]))
    rows = [[_p(h, s["cell_bold"]) for h in ("Check", "Automation", "OWASP", "Result")]]
    for c in ctx["coverage"]:
        rows.append([_p(c["name"], s["small"]), _p(c["automation"], s["small"]),
                     _p((c["owasp_top10"] or "—") + (f" · {c['asvs']}" if c.get("asvs") else ""), s["small"]),
                     _p((c.get("status") or "").title(), s["small"])])
    cvt = Table(rows, colWidths=[62 * mm, 24 * mm, None, 22 * mm], repeatRows=1)
    cvt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")),
                             ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(cvt)

    # ---- Comparison and retest -------------------------------------------------------------
    if changes and changes.get("previous_scan_id"):
        story.append(Paragraph("Comparison with the previous scan", s["h2"]))
        c = changes["counts"]
        rt = changes.get("retest") or {}
        story.append(Paragraph(f"{c['new']} new · {c['resolved']} resolved · {c['recurring']} recurring"
                               + (f" · retest: {rt.get('verified', 0)} fix(es) verified, {rt.get('reopened', 0)} reopened"
                                  if rt else ""), s["body"]))
        for key, title in (("new", "New"), ("resolved", "Resolved")):
            for i in (changes.get(key) or [])[:15]:
                tag = {"verified": " (fix verified)", "reopened": " (marked fixed, still present)"}.get(i.get("retest"), "")
                story.append(Paragraph(f"{title}: <b>{escape(i['issue_type'])}</b>{escape(tag)} — "
                                       f"{_t(_short(i['url'], 90))}", s["small"]))

    # ---- Detected issues -------------------------------------------------------------
    story.append(CondPageBreak(70 * mm))
    story.append(Paragraph("Detected issues", s["h2"]))
    findings = result["findings"]
    if not findings:
        story.append(Paragraph("No issues were detected by the checks that were run.", s["body"]))
    else:
        hdr = [_p(h, s["cell_bold"]) for h in ("Severity", "Issue", "Affected URL / details")]
        rows = [hdr]
        style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EFF6FF")),
                 ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        ctx_reviews = reviews or {}
        ctx_fps = [x["fingerprint"] for x in ctx["findings"]]
        for i, f in enumerate(findings, start=1):
            col = SEV_COLORS.get(f["severity"], MUTED)
            details = (
                f'<font color="#0B1430">{_t(_short(f["url"]))}</font><br/>'
                f'{_t(f["description"])}'
                + (f'<br/><font color="#64748B">Found on: {_t(_short(f["source_page"]))}</font>'
                   if f.get("source_page") and f["source_page"] != f["url"] else "")
                + (f'<br/><font color="#64748B">Evidence: {_t(str(f["evidence"])[:200])}</font>'
                   if f.get("evidence") else "")
                + (f'<br/><b>Why it matters:</b> {_t(f["impact"])}' if f.get("impact") else "")
                + f'<br/><b>Fix:</b> {escape(f["solution"])}'
                + (f'<br/><b>Review:</b> {escape(ctx_reviews[fp]["label"])}'
                   + (f' — {escape(ctx_reviews[fp]["note"])}' if ctx_reviews[fp].get("note") else "")
                   if (fp := ctx_fps[i - 1]) in ctx_reviews else "")
                + _locations_markup(f.get("locations") or [])
            )
            rows.append([
                Paragraph(f'<font color="{col.hexval()}"><b>{escape("Info" if f["severity"] == "info" else SEV_LABELS.get(f["severity"], f["severity"]))}</b></font>',
                          s["small"]),
                Paragraph(f'<b>{escape(f["issue_type"])}</b><br/><font color="#64748B">{escape(f["category"])}</font>',
                          s["small"]),
                Paragraph(details, s["small"]),
            ])
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
        it = Table(rows, colWidths=[20 * mm, 47 * mm, None], repeatRows=1)
        it.setStyle(TableStyle(style))
        story.append(it)

    # ---- Recommendations ---------------------------------------------------------------
    story.append(Paragraph("Recommendations", s["h2"]))
    recs = _recommendations(findings)
    if not recs:
        story.append(Paragraph("No action items. Keep monitoring the site regularly.", s["body"]))
    for n, (sev, issue, sol, count) in enumerate(recs, start=1):
        col = SEV_COLORS[sev]
        story.append(Paragraph(
            f'<b>{n}. {escape(issue)}</b> <font color="{col.hexval()}">[{SEV_LABELS[sev]}]</font> '
            f'<font color="#64748B">— {count} occurrence(s)</font><br/>{escape(sol)}', s["body"]))
        story.append(Spacer(1, 2.5 * mm))

    # ---- Evidence index and limitations ------------------------------------------------------
    story.append(Paragraph("Evidence", s["h2"]))
    if not ctx["evidence"]:
        story.append(Paragraph("No evidence items were stored for this scan.", s["muted"]))
    for e in ctx["evidence"][:60]:
        story.append(Paragraph(f"{escape(e['name'])} — {escape(e['kind'])}, {e['size_bytes'] / 1024:.1f} KiB, "
                               f"SHA-256 {escape(e['sha256'])}", s["small"]))
    story.append(Paragraph("Limitations", s["h3"]))
    for line in ctx["limitations"]:
        story.append(Paragraph("• " + escape(line), s["muted"]))

    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("About this report", s["h3"]))
    story.append(Paragraph(escape(DISCLAIMER), s["muted"]))

    doc.build(story, onFirstPage=_cover, onLaterPages=_header_footer)
    return output_path


MAX_PDF_LOCATIONS = 5


def _locations_markup(locs: list) -> str:
    """Exact locations as compact lines: page · line N · snippet / description."""
    if not locs:
        return ""
    lines = []
    for loc in locs[:MAX_PDF_LOCATIONS]:
        parts = []
        if loc.get("page"):
            parts.append(_t(_short(loc["page"], 90)))
        if loc.get("line"):
            parts.append(f"line {int(loc['line'])}")
        if loc.get("where"):
            parts.append(_t(loc["where"]))
        line = " · ".join(parts)
        if loc.get("snippet"):
            line += f'<br/>&nbsp;&nbsp;<font face="{FONT}" color="#92400E">{_t(loc["snippet"][:160])}</font>'
        lines.append(line)
    more = len(locs) - MAX_PDF_LOCATIONS
    tail = f"<br/>… and {more} more location(s)" if more > 0 else ""
    return '<br/><b>Location:</b><br/><font color="#334155">' + "<br/>".join(lines) + tail + "</font>"


def _short(url, limit=140):
    url = str(url or "")
    return url if len(url) <= limit else url[: limit - 1] + "…"
