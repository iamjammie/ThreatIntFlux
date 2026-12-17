"""Source connectors. Each returns structured records exactly as the source reported them.

A connector either returns data or raises; it never invents defaults. Fields a
source does not provide are left as None so the UI can show "not reported".
"""
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, List, Optional

from tifcollect import net
from tifcollect.sanitize import classify_ioc, clean_text, defang, first_sentence, safe_url

try:  # defusedxml blocks entity-expansion and external-entity attacks in hostile feeds
    from defusedxml import ElementTree as SafeET
except ImportError:  # pragma: no cover - required in production, see requirements.txt
    SafeET = None


class ConnectorError(Exception):
    pass


class NotConfigured(Exception):
    pass


@dataclass
class Result:
    records: Any
    meta: Dict[str, Any] = field(default_factory=dict)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def to_iso(value: Any) -> Optional[str]:
    """Normalise a source timestamp to ISO-8601 UTC, or None if absent/unparseable."""
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc).replace(microsecond=0).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    for parse in (
        lambda t: datetime.fromisoformat(t.replace("Z", "+00:00")),
        parsedate_to_datetime,
        lambda t: datetime.strptime(t, "%Y-%m-%d %H:%M:%S UTC"),
        lambda t: datetime.strptime(t, "%Y-%m-%d %H:%M:%S"),
        lambda t: datetime.strptime(t, "%Y-%m-%d"),
    ):
        try:
            parsed = parse(text)
        except (ValueError, TypeError, IndexError):
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    return None


def date_only(value: Any) -> Optional[str]:
    iso = to_iso(value)
    return iso[:10] if iso else None


def _auth(source: Dict[str, Any]) -> (Dict[str, str], List[str]):
    """Headers for an authenticated source, and the secret values to redact."""
    auth = source.get("auth") or {}
    names = auth.get("env") or []
    names = [names] if isinstance(names, str) else list(names)
    key = next((os.environ[n].strip() for n in names if os.environ.get(n, "").strip()), "")
    if not key:
        if auth.get("required"):
            raise NotConfigured(f"set the {names[0] if names else 'API key'} secret to enable this source")
        return {}, []
    header = auth.get("header")
    if not header:
        return {}, [key]
    value = f"{auth['scheme']} {key}" if auth.get("scheme") else key
    return {header: value}, [key]


# --------------------------------------------------------------------------- KEV
KEV_FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
              "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes", "cwes")


def parse_kev(payload: Any) -> Result:
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ConnectorError("KEV payload has no 'vulnerabilities' list")
    items = []
    for raw in payload["vulnerabilities"]:
        if not isinstance(raw, dict):
            continue
        cve = str(raw.get("cveID", "")).upper().strip()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve):
            continue
        notes = clean_text(raw.get("notes"), 1200) or ""
        items.append({
            "cve": cve,
            "vendor": clean_text(raw.get("vendorProject"), 80),
            "product": clean_text(raw.get("product"), 120),
            "name": clean_text(raw.get("vulnerabilityName"), 200),
            "date_added": date_only(raw.get("dateAdded")),
            "description": clean_text(raw.get("shortDescription"), 600),
            "required_action": clean_text(raw.get("requiredAction"), 400),
            "due_date": date_only(raw.get("dueDate")),
            "ransomware_use": clean_text(raw.get("knownRansomwareCampaignUse"), 20) or "Unknown",
            "cwes": [c for c in (raw.get("cwes") or []) if isinstance(c, str) and re.fullmatch(r"CWE-\d+|NVD-CWE-\w+", c)],
            "references": [u for u in (safe_url(t.strip()) for t in re.split(r"[\s;]+", notes)) if u][:5],
        })
    meta = {"catalog_version": clean_text(payload.get("catalogVersion"), 40),
            "date_released": to_iso(payload.get("dateReleased")), "count": len(items)}
    return Result(items, meta)


def collect_kev(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    return parse_kev(net.fetch_json(source["url"]))


# -------------------------------------------------------------------------- EPSS
def parse_epss(payload: Any) -> Dict[str, Dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ConnectorError("EPSS response has no 'data' list")
    scores = {}
    for row in payload["data"]:
        try:
            cve = str(row["cve"]).upper()
            scores[cve] = {"epss": round(float(row["epss"]), 5), "percentile": round(float(row["percentile"]), 5),
                           "date": date_only(row.get("date"))}
        except (KeyError, TypeError, ValueError):
            continue
    return scores


def collect_epss(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    cves = ctx.get("epss_cves") or []
    if not cves:
        raise ConnectorError("no CVEs to score (KEV unavailable)")
    scores: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(cves), 100):
        batch = ",".join(cves[start:start + 100])
        scores.update(parse_epss(net.fetch_json(f"{source['url']}?cve={batch}")))
    return Result(scores, {"scored": len(scores), "requested": len(cves)})


# --------------------------------------------------------------------------- NVD
def parse_nvd(payload: Any) -> Dict[str, Dict[str, Any]]:
    out = {}
    for wrapper in (payload or {}).get("vulnerabilities", []) if isinstance(payload, dict) else []:
        cve = (wrapper or {}).get("cve") or {}
        cve_id = cve.get("id")
        metrics = cve.get("metrics") or {}
        chosen = None
        for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
            rows = metrics.get(key) or []
            primary = next((r for r in rows if r.get("type") == "Primary"), rows[0] if rows else None)
            if primary and isinstance(primary.get("cvssData"), dict):
                data = primary["cvssData"]
                chosen = {"score": data.get("baseScore"), "version": version,
                          "severity": data.get("baseSeverity") or primary.get("baseSeverity"),
                          "source": clean_text(primary.get("source"), 80)}
                break
        if cve_id:
            out[cve_id] = {"cvss": chosen, "published": to_iso(cve.get("published")),
                           "last_modified": to_iso(cve.get("lastModified")),
                           "status": clean_text(cve.get("vulnStatus"), 40)}
    return out


def collect_nvd(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = {}, []
    key = (os.environ.get("NVD_API_KEY") or os.environ.get("NVD_KEY") or "").strip()
    if key:
        headers, secrets = {"apiKey": key}, [key]
    net.configure(ctx["allowed_hosts"], min_interval=0.7 if key else 6.5)  # NVD published rate limits
    try:
        found: Dict[str, Any] = {}
        for cve in (ctx.get("nvd_cves") or [])[: int(source.get("max_lookups", 40))]:
            found.update(parse_nvd(net.fetch_json(f"{source['url']}?cveId={cve}", headers=headers, secrets=secrets)))
        return Result(found, {"looked_up": len(found)})
    finally:
        net.configure(ctx["allowed_hosts"], min_interval=1.0)


# ------------------------------------------------------------------------ ATT&CK
def _ext_id(obj: Dict[str, Any]) -> (Optional[str], Optional[str]):
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], safe_url(ref.get("url"))
    return None, None


def parse_attack(bundle: Any) -> Result:
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ConnectorError("ATT&CK bundle has no objects")
    objects = [o for o in bundle["objects"] if isinstance(o, dict)
               and not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o.get("id"): o for o in objects}
    version = None
    tactics, order = {}, []
    for o in objects:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version") or version
        elif o.get("type") == "x-mitre-tactic":
            tid, url = _ext_id(o)
            tactics[o["id"]] = {"id": tid, "shortname": o.get("x_mitre_shortname"), "name": clean_text(o.get("name"), 60), "url": url}
        elif o.get("type") == "x-mitre-matrix":
            order = o.get("tactic_refs") or order
    tactic_list = [tactics[r] for r in order if r in tactics] or sorted(tactics.values(), key=lambda t: t["id"] or "")
    techniques = {}
    for o in objects:
        if o.get("type") == "attack-pattern":
            tid, url = _ext_id(o)
            if tid:
                techniques[o["id"]] = {
                    "id": tid, "name": clean_text(o.get("name"), 120), "url": url,
                    "tactics": [p.get("phase_name") for p in o.get("kill_chain_phases") or []
                                if p.get("kill_chain_name") == "mitre-attack"],
                    "subtechnique": bool(o.get("x_mitre_is_subtechnique")),
                }
    mitigations = {}
    for o in objects:
        if o.get("type") == "course-of-action":
            mid, url = _ext_id(o)
            if mid and mid.startswith("M"):
                mitigations[o["id"]] = {"id": mid, "name": clean_text(o.get("name"), 120), "url": url}
    technique_mitigations: Dict[str, set] = {}
    software = {}
    for o in objects:
        if o.get("type") in ("malware", "tool"):
            sid, url = _ext_id(o)
            software[o["id"]] = {"id": sid, "name": clean_text(o.get("name"), 80), "type": o["type"], "url": url}
    groups, campaigns = {}, {}
    for o in objects:
        if o.get("type") == "intrusion-set":
            gid, url = _ext_id(o)
            groups[o["id"]] = {
                "id": gid, "name": clean_text(o.get("name"), 80), "url": url,
                "aliases": [a for a in (clean_text(x, 80) for x in o.get("aliases") or []) if a],
                "description": first_sentence(o.get("description")),
                "modified": to_iso(o.get("modified")), "techniques": set(), "software": set(), "campaigns": set(),
            }
        elif o.get("type") == "campaign":
            cid, url = _ext_id(o)
            campaigns[o["id"]] = {
                "id": cid, "name": clean_text(o.get("name"), 100), "url": url,
                "description": first_sentence(o.get("description")),
                "first_seen": date_only(o.get("first_seen")), "last_seen": date_only(o.get("last_seen")),
                "groups": set(), "techniques": set(), "software": set(),
            }
    for o in objects:
        if o.get("type") != "relationship":
            continue
        src, tgt, rel = o.get("source_ref"), o.get("target_ref"), o.get("relationship_type")
        holder = groups.get(src) or campaigns.get(src)
        if rel == "mitigates" and src in mitigations and tgt in techniques:
            technique_mitigations.setdefault(techniques[tgt]["id"], set()).add(mitigations[src]["id"])
        if rel == "uses" and holder is not None:
            if tgt in techniques:
                holder["techniques"].add(techniques[tgt]["id"])
            elif tgt in software:
                holder["software"].add(software[tgt]["name"])
        elif rel == "attributed-to" and src in campaigns and tgt in groups:
            campaigns[src]["groups"].add(groups[tgt]["name"])
            groups[tgt]["campaigns"].add(campaigns[src]["name"])

    def finish(entry: Dict[str, Any]) -> Dict[str, Any]:
        return {k: sorted(v) if isinstance(v, set) else v for k, v in entry.items()}

    data = {
        "version": clean_text(version, 20),
        "tactics": tactic_list,
        "techniques": sorted(({**t, "mitigations": sorted(technique_mitigations.get(t["id"], ()))} for t in techniques.values()),
                             key=lambda t: t["id"]),
        "mitigations": sorted(mitigations.values(), key=lambda m: m["id"]),
        "groups": sorted((finish(g) for g in groups.values() if g["id"]), key=lambda g: g["name"] or ""),
        "campaigns": sorted((finish(c) for c in campaigns.values() if c["id"]),
                            key=lambda c: c["last_seen"] or "", reverse=True),
    }
    del by_id
    return Result(data, {"count": len(data["techniques"]), "techniques": len(data["techniques"]), "groups": len(data["groups"]),
                         "campaigns": len(data["campaigns"]), "version": data["version"]})


def collect_attack(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    return parse_attack(net.fetch_json(source["url"], timeout=120))


# ----------------------------------------------------------------------- RSS/Atom
_NS = {"atom": "http://www.w3.org/2005/Atom", "content": "http://purl.org/rss/1.0/modules/content/",
       "dc": "http://purl.org/dc/elements/1.1/"}


def _text(node: Any, path: str) -> Optional[str]:
    found = node.find(path, _NS)
    return found.text if found is not None and found.text else None


def parse_feed(body: bytes, max_items: int = 40) -> List[Dict[str, Any]]:
    """RSS 2.0 / Atom 1.0 -> [{title, url, published, summary_text}] (all untrusted, sanitized)."""
    if SafeET is None:
        raise ConnectorError("defusedxml is required to parse feeds safely")
    try:
        root = SafeET.fromstring(body, forbid_dtd=True)
    except Exception as exc:
        raise ConnectorError(f"feed is not well-formed XML ({type(exc).__name__})") from None
    entries = []
    if root.tag.endswith("rss") or root.find("channel") is not None:
        for item in root.iter("item"):
            entries.append({
                "title": _text(item, "title"), "url": _text(item, "link") or _text(item, "guid"),
                "published": _text(item, "pubDate") or _text(item, "dc:date"),
                "summary": _text(item, "description") or _text(item, "content:encoded"),
                "categories": [c.text for c in item.findall("category") if c.text],
            })
    elif root.tag.endswith("feed"):
        for entry in root.findall("atom:entry", _NS):
            link = None
            for candidate in entry.findall("atom:link", _NS):
                if candidate.get("rel") in (None, "alternate"):
                    link = candidate.get("href")
                    break
            entries.append({
                "title": _text(entry, "atom:title"), "url": link,
                "published": _text(entry, "atom:published") or _text(entry, "atom:updated"),
                "summary": _text(entry, "atom:summary") or _text(entry, "atom:content"),
                "categories": [c.get("term") for c in entry.findall("atom:category", _NS) if c.get("term")],
            })
    else:
        raise ConnectorError("document is neither RSS nor Atom")
    out = []
    for e in entries[:max_items]:
        title, url = clean_text(e["title"], 300), safe_url((e["url"] or "").strip())
        if not title or not url:
            continue
        out.append({"title": title, "url": url, "published": to_iso(e["published"]),
                    "summary_text": clean_text(e["summary"], 2000),
                    "categories": [c for c in (clean_text(x, 60) for x in e["categories"][:10]) if c]})
    return out


def collect_rss(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    items = parse_feed(net.fetch(source["url"], max_bytes=5_000_000), int(source.get("max_items", 40)))
    return Result(items, {"items": len(items)})


# ------------------------------------------------------------------------ abuse.ch
def _ioc(value: Any, source: Dict[str, Any], **extra: Any) -> Optional[Dict[str, Any]]:
    text = str(value or "").strip()
    ind_type = classify_ioc(text)
    if not ind_type or len(text) > 2048:
        return None
    if ind_type in ("ipv4", "ipv6") and text.count(":") == 1 and ind_type == "ipv4":
        text = text.split(":", 1)[0]
    return {"type": ind_type, "value": defang(ind_type, text if ind_type not in ("md5", "sha1", "sha256") else text.lower()),
            "source_id": source["id"], **extra}


def parse_feodo(payload: Any, source: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(payload, list):
        raise ConnectorError("Feodo Tracker response is not a JSON array")
    out = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        ioc = _ioc(row.get("ip_address"), source, threat="botnet_cc",
                   malware=clean_text(row.get("malware"), 60), port=row.get("port") if isinstance(row.get("port"), int) else None,
                   first_seen=to_iso(row.get("first_seen")), last_seen=to_iso(row.get("last_online")),
                   status=clean_text(row.get("status"), 20), confidence=None,
                   reference=f"https://feodotracker.abuse.ch/browse/host/{row.get('ip_address')}/" if row.get("ip_address") else None,
                   reported_country=clean_text(row.get("country"), 2))
        if ioc:
            out.append(ioc)
    return out


def collect_feodo(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = _auth(source)
    items = parse_feodo(net.fetch_json(source["url"], headers=headers, secrets=secrets), source)
    return Result(items, {"items": len(items)})


def parse_threatfox(payload: Any, source: Dict[str, Any], limit: int) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict):
        raise ConnectorError("ThreatFox response is not an object")
    if payload.get("query_status") not in ("ok", "no_result"):
        raise ConnectorError(f"ThreatFox query_status: {clean_text(payload.get('query_status'), 40)}")
    out = []
    for row in (payload.get("data") or [])[:limit]:
        if not isinstance(row, dict):
            continue
        confidence = row.get("confidence_level")
        ioc = _ioc(row.get("ioc"), source, threat=clean_text(row.get("threat_type"), 40),
                   malware=clean_text(row.get("malware_printable"), 60),
                   first_seen=to_iso(row.get("first_seen")), last_seen=to_iso(row.get("last_seen")),
                   confidence=confidence if isinstance(confidence, int) else None, status=None,
                   reference=f"https://threatfox.abuse.ch/ioc/{row['id']}/" if str(row.get("id", "")).isdigit() else None,
                   tags=[t for t in (clean_text(x, 40) for x in (row.get("tags") or [])[:8]) if t])
        if ioc:
            out.append(ioc)
    return out


def collect_threatfox(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = _auth(source)
    headers["Content-Type"] = "application/json"
    payload = net.fetch_json(source["url"], headers=headers, secrets=secrets,
                             data=json.dumps({"query": "get_iocs", "days": 1}).encode())
    items = parse_threatfox(payload, source, int(source.get("max_items", 400)))
    return Result(items, {"items": len(items)})


def parse_urlhaus(payload: Any, source: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict) or payload.get("query_status") not in ("ok", "no_results"):
        raise ConnectorError("URLhaus returned an unexpected response")
    out = []
    for row in payload.get("urls") or []:
        if not isinstance(row, dict):
            continue
        ioc = _ioc(row.get("url"), source, threat=clean_text(row.get("threat"), 40), malware=None,
                   first_seen=to_iso(row.get("date_added")), last_seen=None, confidence=None,
                   status=clean_text(row.get("url_status"), 20), reference=safe_url(row.get("urlhaus_reference")),
                   tags=[t for t in (clean_text(x, 40) for x in (row.get("tags") or [])[:8]) if t])
        if ioc:
            out.append(ioc)
    return out


def collect_urlhaus(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = _auth(source)
    items = parse_urlhaus(net.fetch_json(source["url"], headers=headers, secrets=secrets), source)
    return Result(items, {"items": len(items)})


# -------------------------------------------------------------------------- GHSA
def parse_ghsa(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, list):
        raise ConnectorError("GitHub advisories response is not a list")
    out = []
    for row in payload:
        if not isinstance(row, dict) or not row.get("ghsa_id"):
            continue
        packages = []
        for vuln in row.get("vulnerabilities") or []:
            pkg = (vuln or {}).get("package") or {}
            if pkg.get("name"):
                packages.append(f"{clean_text(pkg.get('ecosystem'), 20)}:{clean_text(pkg.get('name'), 80)}")
        cvss = (row.get("cvss_severities") or {}).get("cvss_v4") or row.get("cvss") or {}
        out.append({
            "id": clean_text(row["ghsa_id"], 40), "cve": clean_text(row.get("cve_id"), 30),
            "summary": clean_text(row.get("summary"), 240), "severity": clean_text(row.get("severity"), 20),
            "cvss_score": cvss.get("score") if isinstance(cvss.get("score"), (int, float)) else None,
            "packages": sorted(set(packages))[:6], "published": to_iso(row.get("published_at")),
            "updated": to_iso(row.get("updated_at")), "url": safe_url(row.get("html_url")),
        })
    return out


def collect_ghsa(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = _auth(source)
    headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    items = parse_ghsa(net.fetch_json(source["url"], headers=headers, secrets=secrets))
    return Result(items, {"items": len(items)})


# --------------------------------------------------------------- MalwareBazaar
def parse_malwarebazaar(payload: Any, source: Dict[str, Any], limit: int) -> List[Dict[str, Any]]:
    """Sample metadata only (hashes, signature, type). Samples themselves are never downloaded."""
    if not isinstance(payload, dict) or payload.get("query_status") not in ("ok", "no_results"):
        raise ConnectorError(f"MalwareBazaar query_status: {clean_text((payload or {}).get('query_status') if isinstance(payload, dict) else None, 40)}")
    out = []
    for row in (payload.get("data") or [])[:limit]:
        if not isinstance(row, dict):
            continue
        sha = str(row.get("sha256_hash") or "").lower()
        ioc = _ioc(sha, source, threat="malware_sample", malware=clean_text(row.get("signature"), 60),
                   first_seen=to_iso(row.get("first_seen")), last_seen=to_iso(row.get("last_seen")), confidence=None,
                   status=clean_text(row.get("file_type"), 20),
                   reference=f"https://bazaar.abuse.ch/sample/{sha}/" if len(sha) == 64 else None,
                   tags=[t for t in (clean_text(x, 40) for x in (row.get("tags") or [])[:8]) if t])
        if ioc and ioc["type"] == "sha256":
            out.append(ioc)
    return out


def collect_malwarebazaar(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = _auth(source)
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    payload = net.fetch_json(source["url"], headers=headers, secrets=secrets, data=b"query=get_recent&selector=100")
    items = parse_malwarebazaar(payload, source, int(source.get("max_items", 100)))
    return Result(items, {"items": len(items)})


# ------------------------------------------------------------------------- OTX
def parse_otx_pulses(payload: Any) -> List[Dict[str, Any]]:
    """Subscribed pulses -> report-like entries. Pulse text is not republished; indicators are counted only."""
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ConnectorError("OTX response has no 'results' list")
    out = []
    for pulse in payload["results"]:
        if not isinstance(pulse, dict) or not pulse.get("id") or not pulse.get("name"):
            continue
        pid = str(pulse["id"]).strip()
        if not re.fullmatch(r"[0-9a-fA-F]{16,32}", pid):
            continue
        adversary = clean_text(pulse.get("adversary"), 80)
        families = [clean_text(f.get("display_name") if isinstance(f, dict) else f, 60) for f in pulse.get("malware_families") or []]
        attack = [clean_text(a.get("id") if isinstance(a, dict) else a, 20) for a in pulse.get("attack_ids") or []]
        extra = " ".join(filter(None, [adversary or "", " ".join(f for f in families if f), " ".join(a for a in attack if a),
                                       " ".join(clean_text(t, 40) or "" for t in (pulse.get("tags") or [])[:15]),
                                       " ".join(clean_text(c, 40) or "" for c in (pulse.get("targeted_countries") or [])[:10]),
                                       " ".join(clean_text(i, 40) or "" for i in (pulse.get("industries") or [])[:10])]))
        out.append({"title": clean_text(pulse["name"], 300), "url": f"https://otx.alienvault.com/pulse/{pid}",
                    "published": to_iso(pulse.get("created")) or to_iso(pulse.get("modified")),
                    "summary_text": extra or None, "categories": [],
                    "named_actor": adversary, "indicator_count": len(pulse.get("indicators") or [])})
    return out


def collect_otx(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    headers, secrets = _auth(source)
    since = ctx.get("otx_since") or ""
    url = f"{source['url']}?limit=50" + (f"&modified_since={since}" if since else "")
    items = parse_otx_pulses(net.fetch_json(url, headers=headers, secrets=secrets))
    return Result(items, {"items": len(items)})


# ----------------------------------------------------------------- ransomware.live
def parse_ransomware_live(payload: Any) -> List[Dict[str, Any]]:
    """Leak-site claims. Unverified by definition: these are the extortion groups' own posts."""
    if not isinstance(payload, list):
        raise ConnectorError("ransomware.live response is not a list")
    out = []
    for row in payload:
        if not isinstance(row, dict) or not row.get("group_name"):
            continue
        country = clean_text(row.get("country"), 2)
        out.append({"group": clean_text(row.get("group_name"), 60), "victim": clean_text(row.get("post_title"), 120),
                    "discovered": to_iso(row.get("discovered")), "published": to_iso(row.get("published")),
                    "country": country.upper() if country and re.fullmatch(r"[A-Za-z]{2}", country) else None,
                    "sector": clean_text(row.get("activity"), 60), "url": safe_url(row.get("url"))})
    return out


def collect_ransomware_live(source: Dict[str, Any], ctx: Dict[str, Any]) -> Result:
    items = parse_ransomware_live(net.fetch_json(source["url"]))
    return Result(items, {"items": len(items)})


CONNECTORS: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], Result]] = {
    "kev": collect_kev, "epss": collect_epss, "nvd": collect_nvd, "attack": collect_attack, "rss": collect_rss,
    "feodo": collect_feodo, "threatfox": collect_threatfox, "urlhaus": collect_urlhaus, "ghsa": collect_ghsa,
    "malwarebazaar": collect_malwarebazaar, "otx": collect_otx, "ransomware_live": collect_ransomware_live,
}
