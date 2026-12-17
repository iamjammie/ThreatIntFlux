"""Translate raw provider API responses into SourceResult objects. Pure stdlib.

Only fields that the provider actually returned are used. Missing fields stay
empty/None; nothing is inferred beyond the documented threshold mappings.
"""
from typing import Any, Dict, List, Optional

from app.scoring import SourceResult, unique
from app.timeutil import earliest, latest, parse_ts

VT_GUI_PATH = {"ipv4": "ip-address", "ipv6": "ip-address", "domain": "domain", "url": "url"}


class ProviderResponseError(ValueError):
    """The provider answered, but not with a usable result."""


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def parse_virustotal(ind_type: str, payload: Dict[str, Any], malicious_threshold: int = 5) -> SourceResult:
    data = _dict(_dict(payload).get("data"))
    attrs = _dict(data.get("attributes"))
    if not attrs:
        raise ProviderResponseError("VirusTotal response has no attributes")
    stats = {k: _int(v) for k, v in _dict(attrs.get("last_analysis_stats")).items()}
    malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
    total = sum(stats.values())
    if total == 0:
        verdict, score = "unknown", None
    else:
        score = round(100 * malicious / total)
        if malicious >= malicious_threshold:
            verdict = "malicious"
        elif malicious > 0 or suspicious > 0:
            verdict = "suspicious"
        else:
            verdict = "clean"
    ptc = _dict(attrs.get("popular_threat_classification"))
    categories = [_dict(c).get("value") for c in _list(ptc.get("popular_threat_category"))]
    categories += list(_dict(attrs.get("categories")).values())  # vendor categorisation (domains/URLs)
    malware = [ptc.get("suggested_threat_label")]
    malware += [_dict(n).get("value") for n in _list(ptc.get("popular_threat_name"))]
    detections: Dict[str, Any] = {"engines_total": total, **stats}
    if "reputation" in attrs:
        detections["community_reputation"] = attrs.get("reputation")
    last_analysis = parse_ts(attrs.get("last_analysis_date"))
    if last_analysis:
        detections["last_analysis_date"] = last_analysis.isoformat()
    for key in ("as_owner", "asn", "type_description", "meaningful_name"):
        if attrs.get(key) not in (None, ""):
            detections[key] = attrs[key]
    geo = {"country_code": attrs["country"]} if isinstance(attrs.get("country"), str) and attrs["country"] else None
    object_id = data.get("id")
    gui = "file" if ind_type in ("md5", "sha1", "sha256") else VT_GUI_PATH.get(ind_type)
    reference = f"https://www.virustotal.com/gui/{gui}/{object_id}" if gui and object_id else None
    return SourceResult(
        source="virustotal", verdict=verdict, score=score, detections=detections,
        categories=unique(categories), malware=unique(malware), tags=unique(_list(attrs.get("tags"))),
        first_seen=parse_ts(attrs.get("first_submission_date")),
        last_seen=parse_ts(attrs.get("last_submission_date")),
        reference_url=reference, geo=geo,
    )


def parse_abuseipdb(payload: Dict[str, Any], malicious_threshold: int = 75, suspicious_threshold: int = 25) -> SourceResult:
    data = _dict(_dict(payload).get("data"))
    if "abuseConfidenceScore" not in data:
        raise ProviderResponseError("AbuseIPDB response has no abuseConfidenceScore")
    score = _int(data.get("abuseConfidenceScore"))
    if score >= malicious_threshold:
        verdict = "malicious"
    elif score >= suspicious_threshold:
        verdict = "suspicious"
    else:
        verdict = "clean"
    detections = {
        "abuse_confidence_score": score,
        "total_reports": data.get("totalReports"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "is_whitelisted": data.get("isWhitelisted"),
        "is_tor": data.get("isTor"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
    }
    detections = {k: v for k, v in detections.items() if v is not None}
    country = data.get("countryCode")
    ip = data.get("ipAddress")
    return SourceResult(
        source="abuseipdb", verdict=verdict, score=score, detections=detections,
        tags=["tor-exit"] if data.get("isTor") else [],
        last_seen=parse_ts(data.get("lastReportedAt")),
        reference_url=f"https://www.abuseipdb.com/check/{ip}" if ip else None,
        geo={"country_code": country} if country else None,
    )


def parse_urlhaus(kind: str, payload: Dict[str, Any]) -> SourceResult:
    """kind is 'url', 'host' or 'payload' (the URLhaus endpoint that was queried)."""
    payload = _dict(payload)
    status = payload.get("query_status")
    if status == "no_results":
        return SourceResult(source="urlhaus", status="not_found")
    if status != "ok":
        raise ProviderResponseError(f"URLhaus query_status: {status}")
    reference = payload.get("urlhaus_reference")
    if kind == "url":
        payloads = _list(payload.get("payloads"))
        return SourceResult(
            source="urlhaus", verdict="malicious",
            detections={k: payload[k] for k in ("url_status", "blacklists", "takedown_time_seconds") if payload.get(k) is not None},
            categories=unique([payload.get("threat")]),
            malware=unique(_dict(p).get("signature") for p in payloads),
            tags=unique(_list(payload.get("tags"))),
            first_seen=parse_ts(payload.get("date_added")),
            last_seen=parse_ts(payload.get("last_online")),
            reference_url=reference,
        )
    if kind == "host":
        urls = [_dict(u) for u in _list(payload.get("urls"))]
        online = sum(1 for u in urls if u.get("url_status") == "online")
        # A host listing means malware URLs were reported on this host. Shared
        # hosting and code-hosting sites appear here too, so this maps to
        # "suspicious" and the counts are surfaced for the analyst to judge.
        return SourceResult(
            source="urlhaus", verdict="suspicious",
            detections={"listed_url_count": payload.get("url_count"), "listed_urls_online": online,
                        "blacklists": payload.get("blacklists")},
            categories=unique(u.get("threat") for u in urls),
            tags=unique(t for u in urls for t in _list(u.get("tags"))),
            first_seen=parse_ts(payload.get("firstseen")),
            last_seen=latest(*(parse_ts(u.get("date_added")) for u in urls)),
            reference_url=reference,
        )
    if kind == "payload":
        return SourceResult(
            source="urlhaus", verdict="malicious",
            detections={k: payload[k] for k in ("file_type", "file_size", "url_count") if payload.get(k) is not None},
            malware=unique([payload.get("signature")]),
            first_seen=parse_ts(payload.get("firstseen")),
            last_seen=parse_ts(payload.get("lastseen")),
            reference_url=reference,
        )
    raise ProviderResponseError(f"unknown URLhaus query kind: {kind}")


def parse_otx(ind_type: str, value: str, payload: Dict[str, Any], section: Optional[str] = None) -> SourceResult:
    payload = _dict(payload)
    pulse_info = _dict(payload.get("pulse_info"))
    if "pulse_info" not in payload:
        raise ProviderResponseError("OTX response has no pulse_info")
    pulses = [_dict(p) for p in _list(pulse_info.get("pulses"))]
    count = _int(pulse_info.get("count")) or len(pulses)
    validation = [_dict(v).get("name") or _dict(v).get("source") for v in _list(payload.get("validation"))]
    validation = unique(validation)
    geo = None
    if payload.get("country_code") or payload.get("latitude") is not None:
        geo = {"country_code": payload.get("country_code"),
               "latitude": payload.get("latitude"), "longitude": payload.get("longitude")}
    reference = f"https://otx.alienvault.com/indicator/{section}/{value}" if section and ind_type != "url" else None
    if count == 0:
        result = SourceResult(source="otx", status="not_found", reference_url=reference, geo=geo)
        return result
    malware: List[Any] = []
    for pulse in pulses:
        for fam in _list(pulse.get("malware_families")):
            malware.append(_dict(fam).get("display_name") if isinstance(fam, dict) else fam)
    detections: Dict[str, Any] = {"pulse_count": count, "pulses": unique((p.get("name") for p in pulses), limit=10)}
    if validation:
        detections["otx_validation"] = validation
    return SourceResult(
        source="otx",
        # OTX pulses are community reports, not verdicts: being referenced is
        # treated as "suspicious" unless OTX itself whitelists the indicator.
        verdict="unknown" if validation else "suspicious",
        detections=detections,
        malware=unique(malware),
        tags=unique(t for p in pulses for t in _list(p.get("tags"))),
        first_seen=earliest(*(parse_ts(p.get("created")) for p in pulses)),
        last_seen=latest(*(parse_ts(p.get("modified")) for p in pulses)),
        reference_url=reference, geo=geo,
    )
