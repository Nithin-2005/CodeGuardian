"""Render a report draft to HTML (Jinja2), PDF (ReportLab) and JSON."""
from __future__ import annotations

import io
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATES = Path(__file__).resolve().parent / "templates"
_env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=select_autoescape(["html", "j2"]))

SEV_COLORS = {"critical": "#b91c1c", "major": "#c2410c", "minor": "#a16207", "info": "#475569"}


def render_html(report: dict) -> str:
    return _env.get_template("report.html.j2").render(r=report, es=report["executive_summary"])


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)


def render_pdf(report: dict) -> bytes:
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

    es = report["executive_summary"]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm,
                            bottomMargin=16 * mm, title=f"CodeGuardian AI report - {es['repository']}")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], alignment=TA_LEFT, fontSize=20, textColor=colors.HexColor("#0f172a"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#1e3a8a"), spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=ss["Heading4"], spaceBefore=6, spaceAfter=2)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    muted = ParagraphStyle("m", parent=body, textColor=colors.HexColor("#64748b"), fontSize=8)
    code = ParagraphStyle("c", parent=ss["Code"], fontSize=7.5, leading=9.5, backColor=colors.HexColor("#f1f5f9"),
                          borderPadding=4)

    def p(text, style=body):
        return Paragraph(escape(str(text)), style)

    def table(rows, widths=None, header=True):
        t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
        style = [("FONTSIZE", (0, 0), (-1, -1), 8), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                 ("VALIGN", (0, 0), (-1, -1), "TOP")]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
        t.setStyle(TableStyle(style))
        return t

    story = [p("CODEGUARDIAN AI · SECURITY & QUALITY REPORT", muted), Paragraph(escape(es["repository"]), h1),
             p(f"Ref {es['branch']} · commit {es['commit']} · {es['mode'].upper()} scan · {es['scan_date'][:19]} UTC · scan {report['scan_id']}", muted),
             Paragraph("1. Executive summary", h2)]
    kpis = [["Overall risk", "Findings", "Blocking", "Critical", "Major", "Minor", "Info"] + (["PR gate"] if es.get("gate_result") else []),
            [es["overall_risk"], es["total_findings"], es["blocking_findings"]] + [es["counts_by_severity"][k] for k in ("critical", "major", "minor", "info")]
            + ([es["gate_result"]] if es.get("gate_result") else [])]
    story += [table(kpis), Spacer(1, 6), p(es["narrative"]), p(f"Model: {es['model']} · prompt {es['prompt_version']}", muted)]

    sc = report["scope"]
    story += [Paragraph("2. Scope and method", h2),
              p(f"{sc['files_scanned']} files scanned, {len(sc['files_skipped'])} skipped; {sc['candidates']} candidates, "
                f"{sc['rejected_by_validation']} rejected by the Code Validation Agent."),
              p("Tools: " + ", ".join(sc["tools_used"])), p("Knowledge sources: " + "; ".join(sc["knowledge_sources"]), muted)]
    if sc.get("untrusted_instruction_markers"):
        story.append(p("Untrusted instructions detected and ignored: " +
                       ", ".join(f"{m['path']}:{m['line']}" for m in sc["untrusted_instruction_markers"]), muted))

    ov = report["overview"]
    story += [Paragraph("3. Findings overview", h2),
              table([["Severity", "Vulnerability", "Bug", "Error", "Code smell"]] +
                    [[s] + [row[c] for c in ("vulnerability", "bug", "error", "code_smell")] for s, row in ov["matrix"].items()]),
              Spacer(1, 4), p(f"Change since last scan: {ov['new']} new · {ov['existing']} existing · {ov['fixed']} fixed"),
              table([["Top risky file", "Findings", "Score"]] + [[f["file"], f["findings"], f["score"]] for f in ov["top_risky_files"]],
                    widths=[110 * mm, 25 * mm, 25 * mm])]

    story.append(Paragraph("4. Detailed findings", h2))
    for f in report["findings"]:
        block = [Paragraph(f"<font color='{SEV_COLORS[f['severity']]}'><b>[{f['severity'].upper()}]</b></font> "
                           f"<b>{escape(f['report_id'])}: {escape(f['title'])}</b>", h3),
                 p(f"{f['category'].replace('_', ' ')} · confidence {f['confidence']:.2f} · {f['file_path']} lines "
                   f"{f['start_line']}-{f['end_line']} · {f.get('cwe') or ''} {f.get('owasp') or ''} · {f.get('status')}", muted),
                 Preformatted(f["evidence"][:1200], code), p(f["explanation"]), p(f"Suggested fix: {f['suggested_fix']}")]
        if f.get("fix_example"):
            block.append(Preformatted(f["fix_example"][:800], code))
        if f.get("sources"):
            block.append(p("Sources: " + " · ".join(f["sources"]), muted))
        story += [KeepTogether(block), Spacer(1, 4)]

    story.append(Paragraph("5. Suppressed findings", h2))
    if report["suppressed"]:
        story.append(table([["Finding", "Location", "Decision", "By", "Reason"]] +
                           [[p(f["title"]), f"{f['file_path']}:{f['start_line']}", f.get("suppression"), f.get("suppressed_by"),
                             p(f.get("suppression_reason", ""))] for f in report["suppressed"]]))
    else:
        story.append(p("None.", muted))

    story.append(Paragraph("6. Dependency and secret scan", h2))
    for d in report["dependencies"]:
        story.append(p(f"• {d['title']} ({d['file_path']}:{d['line']}) — {d['fix']}"))
    for d in report["secrets"]:
        story.append(p(f"• {d['title']} — {d['file_path']}:{d['line']}  {d['evidence']}"))
    if not report["dependencies"] and not report["secrets"]:
        story.append(p("None detected.", muted))

    cq = report["code_quality"]
    story += [Paragraph("7. Code quality", h2), p(f"{cq['smell_count']} code smells · maintainability index {cq['maintainability_index']}/100")]
    if cq["by_rule"]:
        story.append(table([["Smell", "Count"]] + [[k, v] for k, v in cq["by_rule"].items()], widths=[130 * mm, 30 * mm]))

    story.append(Paragraph("8. Recommendations", h2))
    for label, key in (("Fix first", "fix_first"), ("Fix next", "fix_next"), ("Backlog", "backlog")):
        story.append(p(label, h3))
        for a in report["recommendations"][key] or [{"action": "Nothing.", "findings": []}]:
            story.append(p(f"• {a['action']} {('(' + ', '.join(a['findings']) + ')') if a['findings'] else ''}"))

    story.append(Paragraph("9. Validation record", h2))
    v = report.get("validation")
    if v:
        story.append(p(f"Report Validation Agent ({v['validator']}): {v['status'].upper()} on build attempt {report.get('build_attempt', 1)}."))
        story.append(p("Checks: " + ", ".join(v["checks_performed"]), muted))
        for n in v.get("judgement_notes", []):
            story.append(p(f"• {n}", muted))
    story += [Paragraph("Appendix", h2)] + [p(f"• {limit}", muted) for limit in report["appendix"]["limitations"]]
    story.append(p("Raw JSON export: report.json", muted))

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(16 * mm, 8 * mm, f"CodeGuardian AI · {es['repository']} · scan {report['scan_id']}")
        canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
