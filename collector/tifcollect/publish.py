"""Build the static site from a validated snapshot, atomically.

Outputs (all public, all sanitized):
  ThreatIntFlux.html / index.html   standalone portal with the snapshot embedded
  data/latest.json               the snapshot (fetched by hosted/online copies)
  data/snapshot.schema.json      JSON schema of the snapshot
  data/iocs-defanged.csv|json    defanged IOC export
  data/kev-recent.csv            recent KEV additions
  data/attack-navigator-layer.json  ATT&CK Navigator layer of techniques cited in reports
  data/briefing-YYYY-MM-DD.md    the daily briefing as Markdown
"""
import base64
import csv
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

PLACEHOLDER = "/*__SNAPSHOT_JSON__*/null"


def _csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text  # spreadsheet formula injection


def _csv(rows, header) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(v) for v in row])
    return buf.getvalue()


def _sha256(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def embed_json(snapshot: Optional[Dict[str, Any]]) -> str:
    """JSON safe to place inside a <script type="application/json"> element."""
    text = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026") \
               .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def render_html(template: str, snapshot: Optional[Dict[str, Any]], endpoint: str) -> str:
    if PLACEHOLDER not in template:
        raise ValueError("template is missing the snapshot placeholder")
    if not re.fullmatch(r"(https://[^\s\"'<>]+|[A-Za-z0-9_./-]+)", endpoint):
        raise ValueError("endpoint must be an https:// URL or a relative path")
    html = template.replace(PLACEHOLDER, embed_json(snapshot)).replace("__TIF_ENDPOINT__", endpoint)
    connect = ["'self'"]
    if endpoint.startswith("https://"):
        parts = urlsplit(endpoint)
        connect.append(f"https://{parts.netloc}")
    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    styles = re.findall(r"<style>(.*?)</style>", html, re.DOTALL)
    csp = ("default-src 'none'; "
           f"script-src {' '.join(repr(_sha256(s)) for s in scripts) or chr(39) + 'none' + chr(39)}; "
           f"style-src {' '.join(repr(_sha256(s)) for s in styles) or chr(39) + 'none' + chr(39)}; "
           f"connect-src {' '.join(connect)}; img-src data:; font-src 'none'; base-uri 'none'; "
           "form-action 'none'; object-src 'none'")
    return html.replace("__TIF_CSP__", csp)


def briefing_markdown(snapshot: Dict[str, Any]) -> str:
    b = snapshot["briefing"]
    lines = [f"# ThreatIntFlux daily intelligence briefing — {b['date']}", "",
             f"Period: {b['period_start']} to {b['period_end']} (UTC). Generated {snapshot['generated_at']} "
             f"in {snapshot['generator']['mode']} mode.", "", "## Executive summary", ""]
    lines += [f"- {s}" for s in b["executive_summary"]] + [""]
    labels = snapshot.get("claim_labels") or {}
    for section in b["sections"]:
        lines += [f"## {section['title']}", ""]
        if not section["items"]:
            lines += [f"_{section['empty_statement']}_", ""]
            continue
        for item in section["items"]:
            refs = " ".join(f"[{r['source']}]({r['url']})" for r in item["refs"] if r.get("url"))
            lines.append(f"- {item['text']} — *{labels.get(item['claim_type'], item['claim_type'])}* {refs}".rstrip())
        lines.append("")
    lines += ["## Intelligence gaps", ""] + [f"- {g}" for g in b["gaps"]] + ["", "## Method", "", b["method"], ""]
    return "\n".join(lines)


def navigator_layer(snapshot: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    attack = snapshot.get("attack")
    if not attack:
        return None
    observed = attack.get("observed") or []
    top = max((o["count"] for o in observed), default=1)
    return {
        "name": f"ThreatIntFlux — techniques cited in reporting ({snapshot['generated_at'][:10]})",
        "versions": {"attack": str(attack.get("version") or ""), "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": ("Count of collected reports (last 30 days) that explicitly cite each technique ID. "
                        "Citation frequency, not prevalence."),
        "techniques": [{"techniqueID": o["id"], "score": o["count"],
                        "comment": f"Cited in {o['count']} report(s)"} for o in observed],
        "gradient": {"colors": ["#e0f7fa", "#00838f"], "minValue": 0, "maxValue": top},
        "legendItems": [], "showTacticRowBackground": False, "selectTechniquesAcrossTactics": True,
    }


def build_site(snapshot: Dict[str, Any], template: str, schema: Dict[str, Any], out_dir: Path,
               endpoint: str = "data/latest.json") -> Path:
    out_dir = Path(out_dir)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".site-", dir=out_dir.parent))
    try:
        data = stage / "data"
        data.mkdir()
        html = render_html(template, snapshot, endpoint)
        (stage / "ThreatIntFlux.html").write_text(html, encoding="utf-8")
        (stage / "index.html").write_text(html, encoding="utf-8")
        (stage / ".nojekyll").write_text("", encoding="utf-8")
        (data / "latest.json").write_text(json.dumps(snapshot, ensure_ascii=False, indent=None), encoding="utf-8")
        (data / "snapshot.schema.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")
        iocs = (snapshot.get("iocs") or {}).get("items") or []
        (data / "iocs-defanged.json").write_text(json.dumps({
            "generated_at": snapshot["generated_at"], "note": "Defanged. Do not refang without a reason and a safe environment.",
            "items": iocs}, indent=1), encoding="utf-8")
        (data / "iocs-defanged.csv").write_text(_csv(
            ([i["type"], i["value"], i.get("source_name"), i.get("threat"), i.get("malware"), i.get("first_seen"),
              i.get("last_seen"), i.get("collected_at"), i.get("reference")] for i in iocs),
            ["type", "value_defanged", "source", "threat", "malware", "first_seen", "last_seen", "collected_at", "reference"]),
            encoding="utf-8")
        kev = ((snapshot.get("vulnerabilities") or {}).get("kev") or {}).get("recent") or []
        (data / "kev-recent.csv").write_text(_csv(
            ([k["cve"], k.get("vendor"), k.get("product"), k.get("name"), k.get("date_added"), k.get("due_date"),
              k.get("ransomware_use"), (k.get("epss") or {}).get("epss"), (k.get("cvss") or {}).get("score")] for k in kev),
            ["cve", "vendor", "product", "name", "date_added_to_kev", "due_date", "known_ransomware_use", "epss", "cvss"]),
            encoding="utf-8")
        layer = navigator_layer(snapshot)
        if layer:
            (data / "attack-navigator-layer.json").write_text(json.dumps(layer, indent=1), encoding="utf-8")
        (data / f"briefing-{snapshot['briefing']['date']}.md").write_text(briefing_markdown(snapshot), encoding="utf-8")
        (data / "briefing-latest.md").write_text(briefing_markdown(snapshot), encoding="utf-8")
        # Atomic swap: the previous site stays intact until the new one is complete.
        backup = None
        if out_dir.exists():
            backup = out_dir.with_name(out_dir.name + ".previous")
            if backup.exists():
                shutil.rmtree(backup)
            os.replace(out_dir, backup)
        os.replace(stage, out_dir)
        if backup is not None:
            shutil.rmtree(backup, ignore_errors=True)
        return out_dir
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise
