"""Investigation report renderers. Take a plain dict so they are testable alone.

Indicators are always written defanged so a report can never produce a
clickable link to malicious infrastructure.
"""
import io
import json
from typing import Any, Dict, List
from xml.sax.saxutils import escape

GEO_DISCLAIMER = (
    "Geolocation is approximate. It is derived from IP registration data reported by the "
    "cited source and indicates where infrastructure is registered or hosted, not the "
    "confirmed physical location of an attacker."
)


def render_json(report: Dict[str, Any]) -> bytes:
    return json.dumps(report, indent=2, default=str).encode("utf-8")


def _md(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _reporting(ind: Dict[str, Any]) -> List[str]:
    """Sources that returned data (a 'not_found' lookup is listed in the detail table only)."""
    return [s["source_name"] for s in ind["sources"] if s.get("status") != "not_found"]


def render_markdown(report: Dict[str, Any]) -> bytes:
    case = report["case"]
    out: List[str] = [
        f"# Investigation report: {_md(case['title'])}",
        "",
        f"- **Case ID:** {case['id']}",
        f"- **Status:** {case['status']}",
        f"- **Priority:** {case['priority']}",
        f"- **Created by:** {_md(case.get('created_by') or 'unknown')}",
        f"- **Assigned to:** {_md(case.get('assignee') or 'unassigned')}",
        f"- **Opened:** {case.get('created_at')}",
        f"- **Closed:** {case.get('closed_at') or 'not closed'}",
        f"- **Report generated:** {report['generated_at']} by {_md(report.get('generated_by') or 'unknown')}",
        "",
        "## Summary",
        "",
        case.get("description") or "_No description recorded._",
        "",
        f"## Indicators ({len(report['indicators'])})",
        "",
    ]
    if report["indicators"]:
        out += ["| Indicator (defanged) | Type | Verdict | Severity | Sources |", "|---|---|---|---|---|"]
        for ind in report["indicators"]:
            sources = ", ".join(_reporting(ind)) or "none"
            out.append(f"| `{_md(ind['defanged'])}` | {ind['type']} | {ind['verdict']} | "
                       f"{ind.get('severity') or '-'} | {_md(sources)} |")
        out.append("")
        for ind in report["indicators"]:
            out += [f"### `{_md(ind['defanged'])}`", ""]
            if ind.get("categories"):
                out.append(f"- **Threat categories:** {_md(', '.join(ind['categories']))}")
            if ind.get("malware_families"):
                out.append(f"- **Associated malware:** {_md(', '.join(ind['malware_families']))}")
            out.append(f"- **First seen:** {ind.get('first_seen') or 'not reported'}")
            out.append(f"- **Last seen:** {ind.get('last_seen') or 'not reported'}")
            if ind.get("country_code"):
                out.append(f"- **Approximate geolocation:** {ind['country_code']} "
                           f"(source: {ind.get('geo_source') or 'unknown'})")
            out += ["", "| Source | Type | Status | Verdict | Score | First seen | Last seen |", "|---|---|---|---|---|---|---|"]
            for src in ind["sources"]:
                out.append(
                    f"| {_md(src['source_name'])} | {src['source_type']} | {src['status']} | {src['verdict']} | "
                    f"{src['score'] if src.get('score') is not None else '-'} | "
                    f"{src.get('first_seen') or '-'} | {src.get('last_seen') or '-'} |")
            out.append("")
    else:
        out += ["_No indicators linked to this case._", ""]
    if report.get("relationships"):
        out += ["## Indicator relationships", ""]
        for rel in report["relationships"]:
            note = f" - {_md(rel['note'])}" if rel.get("note") else ""
            out.append(f"- `{_md(rel['source'])}` **{rel['relation_type']}** `{_md(rel['target'])}`{note}")
        out.append("")
    out += [f"## Alerts ({len(report.get('alerts', []))})", ""]
    for alert in report.get("alerts", []):
        out.append(f"- [{alert['severity'].upper()}] {_md(alert['title'])} - {alert['status']} ({alert['created_at']})")
    if not report.get("alerts"):
        out.append("_No alerts linked._")
    out += ["", f"## Analyst notes ({len(report.get('notes', []))})", ""]
    for note in report.get("notes", []):
        out += [f"**{_md(note.get('author') or 'unknown')}** - {note['created_at']}", "", note["body"], ""]
    if not report.get("notes"):
        out += ["_No notes recorded._", ""]
    out += ["---", "", f"_{GEO_DISCLAIMER}_", "",
            "_All classifications are attributed to the listed sources; ThreatIntFlux does not generate detections of its own._", ""]
    return "\n".join(out).encode("utf-8")


def render_pdf(report: Dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    body, small = styles["BodyText"], styles["BodyText"].clone("small", fontSize=8, leading=10)
    case = report["case"]

    def p(text: Any, style=body) -> Paragraph:
        return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), style)

    def table(rows: List[List[Any]], widths: List[float]) -> Table:
        head = small.clone("head", textColor=colors.white)
        cells = [[p(c, head if i == 0 else small) for c in row] for i, row in enumerate(rows)]
        t = Table(cells, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#9ca3af")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return t

    story: List[Any] = [
        p(f"Investigation report: {case['title']}", styles["Title"]),
        p(f"Case #{case['id']} | Status: {case['status']} | Priority: {case['priority']}"),
        p(f"Created by: {case.get('created_by') or 'unknown'} | Assigned to: {case.get('assignee') or 'unassigned'}"),
        p(f"Opened: {case.get('created_at')} | Closed: {case.get('closed_at') or 'not closed'}"),
        p(f"Generated: {report['generated_at']} by {report.get('generated_by') or 'unknown'}"),
        Spacer(1, 6 * mm), p("Summary", styles["Heading2"]),
        p(case.get("description") or "No description recorded."),
        Spacer(1, 4 * mm), p(f"Indicators ({len(report['indicators'])})", styles["Heading2"]),
    ]
    if report["indicators"]:
        rows = [["Indicator (defanged)", "Type", "Verdict", "Severity", "Sources", "First seen", "Last seen"]]
        for ind in report["indicators"]:
            rows.append([ind["defanged"], ind["type"], ind["verdict"], ind.get("severity") or "-",
                         ", ".join(_reporting(ind)) or "none",
                         (ind.get("first_seen") or "-")[:19], (ind.get("last_seen") or "-")[:19]])
        story.append(table(rows, [55 * mm, 14 * mm, 18 * mm, 16 * mm, 32 * mm, 22 * mm, 22 * mm]))
    else:
        story.append(p("No indicators linked to this case."))
    if report.get("relationships"):
        story += [Spacer(1, 4 * mm), p("Indicator relationships", styles["Heading2"])]
        story += [p(f"{r['source']}  {r['relation_type']}  {r['target']}" + (f" - {r['note']}" if r.get("note") else ""), small)
                  for r in report["relationships"]]
    story += [Spacer(1, 4 * mm), p(f"Alerts ({len(report.get('alerts', []))})", styles["Heading2"])]
    story += [p(f"[{a['severity'].upper()}] {a['title']} - {a['status']} ({a['created_at']})", small)
              for a in report.get("alerts", [])] or [p("No alerts linked.")]
    story += [Spacer(1, 4 * mm), p(f"Analyst notes ({len(report.get('notes', []))})", styles["Heading2"])]
    for note in report.get("notes", []):
        story += [p(f"{note.get('author') or 'unknown'} - {note['created_at']}", small), p(note["body"]), Spacer(1, 2 * mm)]
    if not report.get("notes"):
        story.append(p("No notes recorded."))
    story += [Spacer(1, 6 * mm), p(GEO_DISCLAIMER, small),
              p("All classifications are attributed to the listed sources; ThreatIntFlux does not generate detections of its own.", small)]
    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                      topMargin=15 * mm, bottomMargin=15 * mm,
                      title=f"ThreatIntFlux case {case['id']}").build(story)
    return buffer.getvalue()


RENDERERS = {
    "md": (render_markdown, "text/markdown; charset=utf-8"),
    "json": (render_json, "application/json"),
    "pdf": (render_pdf, "application/pdf"),
}
