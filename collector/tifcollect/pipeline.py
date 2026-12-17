"""Daily public-intelligence pipeline: collect -> normalise/dedupe -> correlate -> brief -> snapshot.

Guarantees:
* A source that fails (or returns an implausibly small result) never replaces
  good data: its last-known-good section from the previous snapshot is kept and
  marked stale.
* Every record carries its source, the source's own timestamp(s) and the
  collection timestamp. Publication dates are never presented as incident dates.
* Values the run could not determine are null ("unavailable"), never 0.
"""
import hashlib
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

from tifcollect import SCHEMA_VERSION, __version__, net
from tifcollect.connectors import CONNECTORS, ConnectorError, NotConfigured, Result, to_iso
from tifcollect.extract import Matcher, actor_terms, attack_ids, cves
from tifcollect.sanitize import canonical_url, clean_text

REPORT_WINDOW_DAYS = 30
IOC_WINDOW_DAYS = 7
KEV_RECENT_DAYS = 90
HISTORY_DAYS = 180
CLAIM_LABELS = {
    "confirmed_exploitation": "Confirmed exploitation (CISA KEV)",
    "official_advisory": "Official government advisory",
    "vendor_report": "Vendor-reported finding",
    "vendor_advisory": "Vendor security advisory",
    "community_report": "Community-reported (unverified)",
    "unverified_social": "Unverified social media claim",
    "reference_knowledge": "Reference knowledge (not current activity)",
    "model_estimate": "Model estimate",
    "reference": "Reference data",
    "media_report": "Media report (reported, not verified)",
    "leak_site_claim": "Leak-site claim (unverified, attacker's own claim)",
}
TRUST_LABELS = {
    "verified": "Verified: official government, CERT or standards body. Actionable.",
    "trusted": "Trusted: established vendor or community with editorial review. Corroborate before blocking at scale.",
    "unverified": "Unverified: claims without independent confirmation (e.g. leak-site listings). Monitor only.",
    "untrusted": "Untrusted: failed validation or unknown provenance. Excluded from briefings and reports.",
}
REPORT_CONNECTORS = ("rss", "otx")
IOC_CONNECTORS = ("feodo", "threatfox", "urlhaus", "malwarebazaar")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _parse(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _within(value: Optional[str], since: datetime) -> bool:
    parsed = _parse(value)
    return parsed is not None and parsed >= since


def _norm_title(title: str) -> List[str]:
    return [t for t in re.findall(r"[a-z0-9]+", (title or "").lower()) if len(t) > 2]


def _jaccard(a: List[str], b: List[str]) -> float:
    sa, sb = set(a), set(b)
    return len(sa & sb) / len(sa | sb) if sa and sb else 0.0


def _rid(url: str) -> str:
    return hashlib.sha256((canonical_url(url) or url).encode()).hexdigest()[:16]


class Pipeline:
    def __init__(self, sources: List[Dict[str, Any]], watchlists: Dict[str, Any],
                 previous: Optional[Dict[str, Any]] = None, *, now: Optional[datetime] = None,
                 mode: str = "deterministic", tz: str = "Asia/Kolkata",
                 connectors: Optional[Dict[str, Callable[..., Result]]] = None,
                 log: Callable[[str], None] = print, include_private: bool = False):
        self.sources = sources
        self.watch = watchlists
        self.prev = previous or {}
        self.now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        self.mode = mode
        self.tz_name = tz
        self.tz = ZoneInfo(tz) if ZoneInfo else timezone.utc
        self.connectors = connectors or CONNECTORS
        self.log = log
        self.include_private = include_private
        self.tiers = {s["id"]: s.get("trust_tier", "trusted") for s in sources}
        self.status: Dict[str, Dict[str, Any]] = {}
        self.results: Dict[str, Result] = {}
        self.prev_status = {s.get("id"): s for s in self.prev.get("sources", []) if isinstance(s, dict)}

    # ------------------------------------------------------------------ collect
    def _run(self, source: Dict[str, Any], ctx: Dict[str, Any]) -> None:
        sid = source["id"]
        prev = self.prev_status.get(sid, {})
        entry = {
            "id": sid, "name": source["name"], "category": source["category"],
            "official_url": source.get("official_url"), "access": source.get("access"),
            "auth_required": bool((source.get("auth") or {}).get("required")),
            "auth_env": (source.get("auth") or {}).get("env"),
            "frequency": source.get("frequency"), "license": source.get("license"),
            "redistribution": source.get("redistribution"),
            "claim_type": source.get("claim_type"), "reliability": source.get("reliability"),
            "trust_tier": source.get("trust_tier", "trusted"), "public": source.get("public", True),
            "status": "disabled", "last_attempt": None, "last_success": prev.get("last_success"),
            "record_count": None, "error": None, "meta": {},
        }
        self.status[sid] = entry
        if not source.get("enabled", True) or source.get("connector") == "manual":
            entry["error"] = None if source.get("connector") != "manual" else "No documented machine-readable feed; monitored manually."
            entry["status"] = "manual" if source.get("connector") == "manual" else "disabled"
            return
        if not source.get("public", True) and not self.include_private:
            entry.update(status="local_only", error=("Collected only by the local companion (serve.py); its licence or "
                                                      f"content does not permit publishing ({source.get('license') or 'see terms'})."))
            return
        if source.get("url_env") and not source.get("url"):
            entry.update(status="not_configured", error=f"set {source['url_env']} to a feed URL you have verified")
            return
        if source.get("_skip"):
            entry.update(status="failed", error=source["_skip"], last_attempt=_iso(self.now))
            return
        connector = self.connectors.get(source.get("connector"))
        if connector is None:
            entry.update(status="failed", error=f"no connector '{source.get('connector')}'")
            return
        entry["last_attempt"] = _iso(self.now)
        try:
            result = connector(source, ctx)
            minimum = source.get("min_records")
            count = (result.meta or {}).get("count")
            if count is None:
                count = len(result.records) if hasattr(result.records, "__len__") else None
            if minimum and (count is None or count < minimum):
                raise ConnectorError(f"returned {count} records, below the sanity minimum of {minimum}; previous data kept")
            self.results[sid] = result
            entry.update(status="ok", last_success=_iso(self.now), record_count=count,
                         meta={k: v for k, v in (result.meta or {}).items() if isinstance(v, (str, int, float)) or v is None})
            self.log(f"  ok      {sid:22} {count} records")
        except NotConfigured as exc:
            entry.update(status="not_configured", error=str(exc))
            self.log(f"  skip    {sid:22} {exc}")
        except (net.FetchError, ConnectorError) as exc:
            entry.update(status="failed", error=clean_text(str(exc), 300))
            self.log(f"  FAILED  {sid:22} {exc}")
        except Exception as exc:  # a broken connector must not stop the run
            entry.update(status="failed", error=f"unexpected {type(exc).__name__}")
            self.log(f"  FAILED  {sid:22} unexpected {type(exc).__name__}: {exc}")

    def _by_connector(self, name: str) -> List[Dict[str, Any]]:
        return [s for s in self.sources if s.get("connector") == name]

    def _mark_stale(self, sid: str, retained: bool) -> None:
        entry = self.status.get(sid)
        if entry and entry["status"] == "failed" and retained:
            entry["status"] = "stale"

    # ------------------------------------------------------------ vulnerabilities
    def vulnerabilities(self) -> Dict[str, Any]:
        kev_src = next((s for s in self._by_connector("kev")), None)
        prev = self.prev.get("vulnerabilities") or {}
        res = self.results.get(kev_src["id"]) if kev_src else None
        if res is None:
            self._mark_stale(kev_src["id"] if kev_src else "", bool(prev.get("kev")))
            return prev or {"available": False, "kev": None, "ghsa": [], "method": None}
        items = res.records
        today = self.now.date()
        since = today - timedelta(days=KEV_RECENT_DAYS - 1)
        recent = sorted((i for i in items if i["date_added"] and i["date_added"] >= since.isoformat()),
                        key=lambda i: (i["date_added"], i["cve"]), reverse=True)
        daily = Counter(i["date_added"] for i in recent)
        months = Counter(i["date_added"][:7] for i in items if i["date_added"])
        last_12 = []
        cursor = today.replace(day=1)
        for _ in range(12):
            last_12.append(cursor.strftime("%Y-%m"))
            cursor = (cursor - timedelta(days=1)).replace(day=1)
        vendor_all = Counter(i["vendor"] for i in items if i["vendor"])
        vendor_recent = Counter(i["vendor"] for i in recent if i["vendor"])
        product_recent = Counter(f"{i['vendor']} {i['product']}" for i in recent if i["vendor"] and i["product"])
        epss = (self.results.get("first-epss").records if self.results.get("first-epss") else {}) or {}
        nvd = (self.results.get("nvd").records if self.results.get("nvd") else {}) or {}
        prev_recent = {i["cve"]: i for i in ((prev.get("kev") or {}).get("recent") or [])}
        for item in recent:
            old = prev_recent.get(item["cve"], {})
            item["epss"] = epss.get(item["cve"]) or old.get("epss")
            nvd_row = nvd.get(item["cve"])
            item["cvss"] = (nvd_row or {}).get("cvss") or old.get("cvss")
            item["nvd_published"] = (nvd_row or {}).get("published") or old.get("nvd_published")
            item["source_id"] = kev_src["id"]
            item["trust_tier"] = kev_src.get("trust_tier", "verified")
        for sid, data in (("first-epss", epss), ("nvd", nvd)):
            if not data:
                self._mark_stale(sid, any(i.get("epss" if sid == "first-epss" else "cvss") for i in recent))
        ghsa_res = self.results.get("github-advisories")
        ghsa = ghsa_res.records if ghsa_res else (prev.get("ghsa") or [])
        if not ghsa_res:
            self._mark_stale("github-advisories", bool(prev.get("ghsa")))
        return {
            "available": True,
            "method": ("CISA KEV is the authoritative list of CVEs with reliable evidence of exploitation in the wild. "
                       "'Date added' is when CISA catalogued the CVE, not when attacks occurred. EPSS is a model "
                       "probability and CVSS a severity score; neither is evidence of exploitation."),
            "kev": {
                "catalog_version": res.meta.get("catalog_version"), "date_released": res.meta.get("date_released"),
                "total": len(items), "recent_days": KEV_RECENT_DAYS, "recent_count": len(recent),
                "ransomware_known_total": sum(1 for i in items if i["ransomware_use"] == "Known"),
                "ransomware_known_recent": sum(1 for i in recent if i["ransomware_use"] == "Known"),
                "recent": recent[:250],
                "daily_additions": [{"date": (since + timedelta(days=d)).isoformat(),
                                     "count": daily.get((since + timedelta(days=d)).isoformat(), 0)}
                                    for d in range(KEV_RECENT_DAYS)],
                "monthly_additions": [{"month": m, "count": months.get(m, 0)} for m in reversed(last_12)],
                "vendors_all_time": [{"vendor": v, "count": c} for v, c in vendor_all.most_common(15)],
                "vendors_recent": [{"vendor": v, "count": c} for v, c in vendor_recent.most_common(15)],
                "products_recent": [{"product": p, "count": c} for p, c in product_recent.most_common(15)],
                "enrichment": {"epss_scored": sum(1 for i in recent if i.get("epss")),
                               "cvss_scored": sum(1 for i in recent if i.get("cvss"))},
            },
            "ghsa": ghsa,
        }

    # -------------------------------------------------------------------- reports
    def reports(self, known_techniques: set, kev_cves: set) -> List[Dict[str, Any]]:
        since = self.now - timedelta(days=REPORT_WINDOW_DAYS)
        matchers = {key: Matcher(self.watch.get(key) or {})
                    for key in ("vendors", "products", "sectors", "countries", "threat_topics")}
        prev_items = {r["id"]: r for r in (self.prev.get("reports") or {}).get("items", []) if isinstance(r, dict)}
        # Previous items keep their first collection time; supporting sources are rebuilt below.
        merged: Dict[str, Dict[str, Any]] = {}
        for rid, item in prev_items.items():
            for sup in item.get("supporting") or []:
                if sup.get("id") and sup["id"] not in prev_items:
                    merged[sup["id"]] = {**item, **sup, "supporting": []}
            merged[rid] = {**item, "supporting": []}
        failed_with_history = set()
        for source in [s for c in REPORT_CONNECTORS for s in self._by_connector(c)]:
            res = self.results.get(source["id"])
            if res is None:
                if any(r.get("source_id") == source["id"] for r in merged.values()):
                    failed_with_history.add(source["id"])
                continue
            for entry in res.records:
                rid = _rid(entry["url"])
                text = f"{entry['title']} {entry.get('summary_text') or ''} {' '.join(entry.get('categories') or [])}"
                record = {
                    "id": rid, "title": entry["title"], "url": entry["url"],
                    "source_id": source["id"], "source_name": source["name"], "source_category": source["category"],
                    "claim_type": source.get("claim_type", "vendor_report"), "trust_tier": source.get("trust_tier", "trusted"),
                    "named_actors": [entry["named_actor"]] if entry.get("named_actor") else [],
                    "indicator_count": entry.get("indicator_count"),
                    "published_at": entry.get("published"),
                    "collected_at": merged.get(rid, {}).get("collected_at") or _iso(self.now),
                    "incident_date": None,
                    "summary": entry.get("summary_text")[:400] if source.get("redistribution") == "open" and entry.get("summary_text") else None,
                    "cves": cves(text)[:25], "attack_ids": attack_ids(text, known_techniques)[:25],
                    "vendors": matchers["vendors"].match(text), "products": matchers["products"].match(text),
                    "sectors": matchers["sectors"].match(text), "countries": matchers["countries"].match(text),
                    "topics": matchers["threat_topics"].match(text), "actors": [],
                    "_text": text,
                }
                merged[rid] = record
        for sid in failed_with_history:
            self._mark_stale(sid, True)
        kept = [r for r in merged.values() if r.get("trust_tier") != "untrusted" and (
                _within(r.get("published_at"), since) or (not r.get("published_at") and _within(r.get("collected_at"), since)))]
        for r in kept:
            r["kev_cves"] = sorted(set(r.get("cves") or []) & kev_cves)
        return self._dedupe(kept)

    def _dedupe(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Collapse syndicated/duplicate coverage; keep every independent source as supporting evidence."""
        def sort_key(r: Dict[str, Any]) -> str:
            return r.get("published_at") or r.get("collected_at") or ""

        clusters: List[Dict[str, Any]] = []
        by_url: Dict[str, Dict[str, Any]] = {}
        for item in sorted(items, key=sort_key):
            key = canonical_url(item["url"])
            tokens = _norm_title(item["title"])
            when = _parse(sort_key(item))
            target = by_url.get(key)
            if target is None and len(tokens) >= 5:
                for cluster in clusters:
                    other = _parse(sort_key(cluster))
                    close = when is None or other is None or abs((when - other).days) <= 3
                    if close and _jaccard(tokens, cluster["_tokens"]) >= 0.8:
                        target = cluster
                        break
            if target is None:
                item["_tokens"] = tokens
                item["supporting"] = []
                clusters.append(item)
                by_url[key] = item
                continue
            by_url.setdefault(key, target)
            if item["id"] != target["id"] and all(s["id"] != item["id"] for s in target["supporting"]):
                target["supporting"].append({
                    "id": item["id"], "source_id": item["source_id"], "source_name": item["source_name"],
                    "url": item["url"], "title": item["title"], "published_at": item.get("published_at"),
                    "source_category": item.get("source_category"), "claim_type": item.get("claim_type"),
                    "trust_tier": item.get("trust_tier"),
                    "collected_at": item.get("collected_at"),
                    "independent": item["source_id"] != target["source_id"]})
            for field in ("cves", "attack_ids", "vendors", "products", "sectors", "countries", "topics", "kev_cves", "named_actors"):
                target[field] = sorted(set(target.get(field) or []) | set(item.get(field) or []))
            target["_text"] = f"{target.get('_text', '')} {item.get('_text', '')}"
        for cluster in clusters:
            cluster.pop("_tokens", None)
            cluster["source_count"] = 1 + len({s["source_id"] for s in cluster["supporting"] if s["independent"]})
        return sorted(clusters, key=sort_key, reverse=True)

    # ----------------------------------------------------------------------- IOCs
    def iocs(self) -> Dict[str, Any]:
        since = self.now - timedelta(days=IOC_WINDOW_DAYS)
        prev_items = (self.prev.get("iocs") or {}).get("items") or []
        merged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        for item in prev_items:
            merged[(item["type"], item["value"], item["source_id"])] = item
        fresh_sources = set()
        for connector in IOC_CONNECTORS:
            for source in self._by_connector(connector):
                res = self.results.get(source["id"])
                if res is None:
                    self._mark_stale(source["id"], any(i["source_id"] == source["id"] for i in prev_items))
                    continue
                fresh_sources.add(source["id"])
                for item in res.records:
                    key = (item["type"], item["value"], item["source_id"])
                    first_collected = merged.get(key, {}).get("collected_at") or _iso(self.now)
                    merged[key] = {**item, "source_name": source["name"], "claim_type": source.get("claim_type"),
                                   "trust_tier": source.get("trust_tier", "trusted"),
                                   "collected_at": first_collected}

        def recent(item: Dict[str, Any]) -> bool:
            stamp = item.get("last_seen") or item.get("first_seen") or item.get("collected_at")
            return _within(stamp, since) or (item["source_id"] in fresh_sources and _within(item.get("collected_at"), since))

        kept: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for item in merged.values():
            if recent(item) or item["source_id"] in fresh_sources and item["source_id"] == "abusech-feodo":
                kept[item["source_id"]].append(item)
        items: List[Dict[str, Any]] = []
        for sid, rows in kept.items():
            rows.sort(key=lambda r: r.get("last_seen") or r.get("first_seen") or r.get("collected_at") or "", reverse=True)
            items.extend(rows[:400])
        configured = [s["id"] for s in self.sources if s.get("connector") in IOC_CONNECTORS
                      and self.status.get(s["id"], {}).get("status") in ("ok", "stale")]
        return {
            "available": bool(configured),
            "window_days": IOC_WINDOW_DAYS,
            "method": ("Indicators exactly as listed by the named feed, defanged for safe display. Listing reflects the "
                       "feed's own assessment; community feeds are unverified. Absence from these feeds does not mean an "
                       "indicator is safe. Country, where shown, is the feed's registration data and not an attacker location."),
            "counts_by_type": dict(Counter(i["type"] for i in items)),
            "counts_by_source": dict(Counter(i["source_id"] for i in items)),
            "malware_families": [{"family": f, "count": c} for f, c in
                                 Counter(i["malware"] for i in items if i.get("malware")).most_common(15)],
            "items": items,
        }

    # ---------------------------------------------------------------- ransomware
    def ransomware(self) -> Dict[str, Any]:
        """Leak-site claims, aggregated. Victim names only in local (private) mode."""
        src = next(iter(self._by_connector("ransomware_live")), None)
        base = {"available": False, "public": False, "window_days": REPORT_WINDOW_DAYS, "claim_type": "leak_site_claim",
                "trust_tier": "unverified",
                "method": ("Extortion groups' own leak-site claims, aggregated by ransomware.live. Unverified: a claim is not "
                           "confirmation of an attack. Discovery date is when the listing was seen, not the attack date.")}
        if src is None:
            return base
        status = self.status.get(src["id"], {}).get("status")
        if status == "local_only":
            return {**base, "note": "Collected only when running the local companion (serve.py): ransomware.live's API is for personal use."}
        prev = self.prev.get("ransomware") or {}
        res = self.results.get(src["id"])
        if res is None:
            self._mark_stale(src["id"], bool(prev.get("available")))
            return prev if prev.get("available") else {**base, "note": "ransomware.live could not be collected this run."}
        merged = {(c["group"], c.get("victim"), c.get("discovered")): c for c in prev.get("claims") or []}
        for c in res.records:
            merged[(c["group"], c.get("victim"), c.get("discovered"))] = c
        since = self.now - timedelta(days=REPORT_WINDOW_DAYS)
        claims = sorted((c for c in merged.values() if _within(c.get("discovered") or c.get("published"), since)),
                        key=lambda c: c.get("discovered") or "", reverse=True)
        weekly = Counter()
        for c in claims:
            d = _parse(c.get("discovered"))
            if d:
                weekly[(d - timedelta(days=d.weekday())).date().isoformat()] += 1
        day = self.now - timedelta(hours=24)
        recent = [c for c in claims if _within(c.get("discovered"), day)]
        return {**base, "available": True, "public": self.include_private is False, "total": len(claims),
                "last_24h": len(recent),
                "groups_24h": [{"group": g, "count": n} for g, n in Counter(c["group"] for c in recent).most_common(5)],
                "groups": [{"group": g, "count": n} for g, n in Counter(c["group"] for c in claims).most_common(20)],
                "countries": [{"code": g, "count": n} for g, n in Counter(c["country"] for c in claims if c.get("country")).most_common(25)],
                "sectors": [{"sector": g, "count": n} for g, n in Counter(c["sector"] for c in claims if c.get("sector")).most_common(15)],
                "weekly": [{"week": w, "count": n} for w, n in sorted(weekly.items())],
                "india_count": sum(1 for c in claims if c.get("country") == "IN"),
                "claims": claims[:300] if self.include_private else [],
                "note": None if self.include_private else "Victim names are not published; aggregates only."}

    # -------------------------------------------------------------- actors/ATT&CK
    def attack(self) -> Optional[Dict[str, Any]]:
        res = self.results.get("mitre-attack")
        if res is None:
            self._mark_stale("mitre-attack", bool(self.prev.get("attack")))
            return self.prev.get("attack")
        data = res.records
        usage = Counter(t for g in data["groups"] for t in g["techniques"])
        return {
            "version": data["version"], "tactics": data["tactics"],
            "techniques": [{**t, "group_count": usage.get(t["id"], 0)} for t in data["techniques"]],
            "groups": data["groups"], "campaigns": data["campaigns"], "mitigations": data.get("mitigations") or [],
            "attribution": "MITRE ATT&CK\u00ae content \u00a9 The MITRE Corporation, reproduced under the ATT&CK Terms of Use.",
        }

    def correlate_actors(self, attack: Optional[Dict[str, Any]], reports: List[Dict[str, Any]]) -> None:
        if not attack:
            return
        for group in attack["groups"]:
            terms = actor_terms(group["name"], group.get("aliases") or [])
            if not terms:
                group["recent_mentions"] = []
                continue
            matcher = Matcher({group["name"]: terms})
            hits = [r for r in reports if matcher.match(r.get("_text") or r["title"])]
            group["recent_mentions"] = [r["id"] for r in hits][:20]
            for r in hits:
                r["actors"] = sorted(set(r["actors"]) | {group["name"]})

    # --------------------------------------------------------------------- watch
    def watch_sections(self, vulns: Dict[str, Any], reports: List[Dict[str, Any]], ransom: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        vendor_matcher = Matcher(self.watch.get("vendors") or {})
        kev_recent = ((vulns.get("kev") or {}).get("recent") or [])
        kev_by_vendor = Counter()
        for item in kev_recent:
            for label in vendor_matcher.match(f"{item.get('vendor') or ''} {item.get('product') or ''}"):
                kev_by_vendor[label] += 1

        def mentions(field: str) -> Counter:
            return Counter(x for r in reports for x in r.get(field) or [])

        vendor_reports, sector_reports, country_reports, product_reports = (
            mentions("vendors"), mentions("sectors"), mentions("countries"), mentions("products"))
        names = self.watch.get("country_names") or {}
        india = [r for r in reports if "IN" in (r.get("countries") or [])]
        cert_in = self.status.get("cert-in", {})
        return {
            "method": ("Counts of watchlist terms mentioned in collected report titles/summaries in the last "
                       f"{REPORT_WINDOW_DAYS} days, and KEV additions in the last {KEV_RECENT_DAYS} days by vendor. "
                       "A mention does not establish whether a country is the target, victim location, "
                       "infrastructure location or alleged affiliation."),
            "vendors": sorted(({"name": v, "kev_recent": kev_by_vendor.get(v, 0), "report_mentions": vendor_reports.get(v, 0)}
                               for v in (self.watch.get("vendors") or {})),
                              key=lambda x: (-(x["kev_recent"] + x["report_mentions"]), x["name"])),
            "products": sorted(({"name": p, "report_mentions": product_reports.get(p, 0)} for p in (self.watch.get("products") or {})),
                               key=lambda x: (-x["report_mentions"], x["name"])),
            "sectors": sorted(({"name": s, "report_mentions": sector_reports.get(s, 0)} for s in (self.watch.get("sectors") or {})),
                              key=lambda x: (-x["report_mentions"], x["name"])),
            "countries": sorted(({"code": c, "name": names.get(c, c), "report_mentions": n}
                                 for c, n in country_reports.items()), key=lambda x: -x["report_mentions"]),
            "india": {
                "report_ids": [r["id"] for r in india],
                "cert_in_status": cert_in.get("status"),
                "ransomware_claims": (ransom or {}).get("india_count") if (ransom or {}).get("available") else None,
                "statement": (f"{len(india)} collected report(s) in the last {REPORT_WINDOW_DAYS} days mention India "
                              "or Indian entities." if india else
                              f"No collected report in the last {REPORT_WINDOW_DAYS} days mentions India. This reflects "
                              "the sources collected, not an absence of threats to India."),
                "coverage_note": ("CERT-In publishes advisories on cert-in.org.in but no documented machine-readable feed "
                                  "was found. Set CERTIN_FEED_URL to a feed you have verified to collect it; until then "
                                  "check cert-in.org.in manually."),
            },
        }

    # ------------------------------------------------------------------ briefing
    def briefing(self, vulns: Dict[str, Any], reports: List[Dict[str, Any]], iocs: Dict[str, Any],
                 attack: Optional[Dict[str, Any]], leak: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        day = self.now - timedelta(hours=24)
        kev = vulns.get("kev") or {}
        kev_since = (self.now - timedelta(hours=24)).date().isoformat()
        kev_24 = [i for i in kev.get("recent") or [] if (i.get("date_added") or "") >= kev_since]
        new_reports = [r for r in reports if _within(r.get("published_at"), day)]
        undated = [r for r in reports if not r.get("published_at") and _within(r.get("collected_at"), day)]
        recent_reports = new_reports + undated
        refs: Dict[str, Dict[str, str]] = {}

        def ref(title: str, url: Optional[str], source: str) -> Dict[str, str]:
            if url:
                refs[url] = {"title": title, "url": url, "source": source}
            return {"title": title, "url": url, "source": source}

        def report_item(r: Dict[str, Any]) -> Dict[str, Any]:
            extra = []
            if r.get("source_count", 1) > 1:
                extra.append(f"reported by {r['source_count']} independent sources")
            if r.get("kev_cves"):
                extra.append("references KEV-listed " + ", ".join(r["kev_cves"][:3]))
            text = f"{r['title']} ({r['source_name']}{'; ' + '; '.join(extra) if extra else ''})"
            return {"text": text, "claim_type": r["claim_type"], "refs": [ref(r["title"], r["url"], r["source_name"])]}

        def kev_item(i: Dict[str, Any]) -> Dict[str, Any]:
            ransomware = " Known ransomware campaign use." if i.get("ransomware_use") == "Known" else ""
            return {"text": f"{i['cve']} \u2014 {i.get('name') or 'name not reported'} (added to KEV {i.get('date_added')}).{ransomware}",
                    "claim_type": "confirmed_exploitation",
                    "refs": [ref(f"CISA KEV: {i['cve']}", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA KEV")]}

        topic = lambda r, t: t in (r.get("topics") or [])  # noqa: E731
        priority = [kev_item(i) for i in kev_24[:8]]
        priority += [report_item(r) for r in recent_reports if r.get("kev_cves") or r.get("source_count", 1) > 1][:6]
        apt = [report_item(r) for r in recent_reports if r.get("actors") or topic(r, "APT / espionage")][:8]
        ransom = [report_item(r) for r in recent_reports if topic(r, "Ransomware")][:8]
        ransom += [kev_item(i) for i in kev_24 if i.get("ransomware_use") == "Known"][:4]
        if leak and leak.get("available") and leak.get("last_24h"):
            ransom.append({"text": f"{leak['last_24h']} ransomware leak-site claim(s) in the last 24 hours. Most active: "
                                   + ", ".join(f"{g['group']} ({g['count']})" for g in leak.get("groups_24h") or [])
                                   + ". These are the groups' own claims, not confirmed attacks.",
                           "claim_type": "leak_site_claim", "refs": [ref("ransomware.live", "https://www.ransomware.live/", "ransomware.live")]})
        advisories = [report_item(r) for r in recent_reports if r["source_category"] in ("psirt", "government")][:10]
        ghsa_24 = [g for g in vulns.get("ghsa") or [] if _within(g.get("published"), day)]
        advisories += [{"text": f"{g['id']}{' / ' + g['cve'] if g.get('cve') else ''}: {g.get('summary') or 'summary not reported'} "
                                f"({', '.join(g.get('packages') or []) or 'package not reported'})",
                        "claim_type": "vendor_advisory", "refs": [ref(g["id"], g.get("url"), "GitHub Advisory Database")]}
                       for g in ghsa_24[:6]]
        india = [report_item(r) for r in recent_reports if "IN" in (r.get("countries") or [])]
        ioc_items = []
        if iocs.get("available"):
            fams = Counter(i["malware"] for i in iocs["items"] if i.get("malware") and _within(i.get("collected_at") or i.get("first_seen"), day))
            if fams:
                ioc_items.append({"text": "Most-listed malware families in IOC feeds (last 24h): "
                                          + ", ".join(f"{f} ({c})" for f, c in fams.most_common(6))
                                          + ". See the IOC explorer for defanged indicators.",
                                  "claim_type": "community_report", "refs": []})
        attack_obs = Counter(t for r in recent_reports for t in r.get("attack_ids") or [])
        tech_names = {t["id"]: t["name"] for t in (attack or {}).get("techniques") or []}
        attack_items = ([{"text": "ATT&CK techniques explicitly cited in new reports: "
                                  + ", ".join(f"{t} {tech_names.get(t, '')} ({c})".strip() for t, c in attack_obs.most_common(10)),
                          "claim_type": "vendor_report", "refs": []}] if attack_obs else [])
        recommendations = [{"text": f"{i['cve']}: CISA required action \u2014 \u201c{i.get('required_action') or 'not reported'}\u201d"
                                    + (f" Federal due date {i['due_date']}." if i.get("due_date") else ""),
                            "claim_type": "confirmed_exploitation",
                            "refs": [ref(f"CISA KEV: {i['cve']}", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA KEV")]}
                           for i in kev_24[:8]]
        gaps = []
        for entry in self.status.values():
            if entry["status"] in ("failed", "stale"):
                gaps.append(f"{entry['name']}: collection failed this run ({entry.get('error') or 'unknown error'})"
                            + ("; last-known-good data retained." if entry["status"] == "stale" else "."))
            elif entry["status"] == "not_configured":
                gaps.append(f"{entry['name']}: not configured ({entry.get('error')}).")
            elif entry["status"] == "local_only":
                gaps.append(f"{entry['name']}: collected only by the local companion (licence does not permit publishing).")
            elif entry["status"] == "manual":
                gaps.append(f"{entry['name']}: no machine-readable feed; check the official site manually.")
        if undated:
            gaps.append(f"{len(undated)} new report(s) had no publication date; they are listed by collection time.")
        gaps.append("Incident dates are not extracted in deterministic mode; dates shown are publication or catalogue dates.")

        sections = [
            ("priority", "Top priority threats", priority, "No new confirmed exploitation or multi-source reporting in the last 24 hours."),
            ("apt", "APT and campaign reporting", apt, "No new reporting naming a documented threat group or espionage activity in the last 24 hours."),
            ("ransomware", "Ransomware and malware", ransom, "No new ransomware reporting in the last 24 hours from collected sources."),
            ("exploited", "Newly exploited vulnerabilities (CISA KEV)", [kev_item(i) for i in kev_24],
             "CISA added no vulnerabilities to KEV in the last 24 hours." if kev.get("recent") is not None else "KEV data unavailable for this run."),
            ("advisories", "Vendor, product and government advisories", advisories, "No new advisories collected in the last 24 hours."),
            ("india", "India Cyber Watch", india, "No new collected reporting mentions India in the last 24 hours."),
            ("iocs", "Curated IOC activity", ioc_items, "IOC feeds unavailable or quiet in the last 24 hours."),
            ("attack", "MITRE ATT&CK observations", attack_items, "No ATT&CK technique IDs were explicitly cited in new reports."),
            ("recommendations", "Defensive recommendations (attributed)", recommendations,
             "No new source-attributed remediation actions in the last 24 hours."),
        ]
        insufficient = not kev_24 and not recent_reports and not ghsa_24
        summary = []
        if insufficient:
            summary.append("Insufficient new intelligence: no new KEV additions, advisories or reports were collected in "
                           "the 24 hours to this snapshot. No developments are reported rather than inferred.")
        else:
            if kev_24:
                ransom_n = sum(1 for i in kev_24 if i.get("ransomware_use") == "Known")
                summary.append(f"CISA added {len(kev_24)} vulnerabilit{'y' if len(kev_24) == 1 else 'ies'} to the Known "
                               f"Exploited Vulnerabilities catalog ({', '.join(i['cve'] for i in kev_24[:5])}"
                               f"{'…' if len(kev_24) > 5 else ''})" + (f", {ransom_n} with known ransomware use." if ransom_n else "."))
            if recent_reports:
                by_cat = Counter(r["source_category"] for r in recent_reports)
                summary.append(f"{len(recent_reports)} new report(s) and advisories from "
                               f"{len({r['source_id'] for r in recent_reports})} sources "
                               f"({', '.join(f'{n} {c}' for c, n in by_cat.most_common())}).")
            multi = [r for r in recent_reports if r.get("source_count", 1) > 1]
            if multi:
                summary.append(f"{len(multi)} development(s) were covered by more than one independent source.")
            if ghsa_24:
                summary.append(f"{len(ghsa_24)} critical open-source package advisories were published on GitHub.")
        ok = sum(1 for e in self.status.values() if e["status"] == "ok")
        active = sum(1 for e in self.status.values() if e["status"] not in ("disabled", "manual", "local_only"))
        summary.append(f"Collection health: {ok} of {active} automated sources succeeded this run.")
        local = self.now.astimezone(self.tz)
        return {
            "date": local.date().isoformat(), "timezone": self.tz_name,
            "period_start": _iso(day), "period_end": _iso(self.now), "insufficient": insufficient,
            "executive_summary": summary,
            "sections": [{"id": sid, "title": title, "items": items, "empty_statement": empty} for sid, title, items, empty in sections],
            "gaps": gaps, "references": list(refs.values())[:60],
            "method": ("Deterministic mode: generated from collected records by fixed rules. No AI summarisation; "
                       "text is source titles and source-supplied fields with attribution."),
        }

    def summaries(self, vulns: Dict[str, Any], reports: List[Dict[str, Any]], iocs: Dict[str, Any]) -> Dict[str, Any]:
        kev_recent = ((vulns.get("kev") or {}).get("recent") or [])
        out = {}
        for label, days in (("daily", 1), ("weekly", 7), ("monthly", 30)):
            since = self.now - timedelta(days=days)
            kev_n = sum(1 for i in kev_recent if (i.get("date_added") or "") >= since.date().isoformat())
            rep = [r for r in reports if _within(r.get("published_at") or r.get("collected_at"), since)]
            out[label] = {
                "days": days, "kev_added": kev_n if vulns.get("kev") else None,
                "reports": len(rep), "independent_multi_source": sum(1 for r in rep if r.get("source_count", 1) > 1),
                "iocs": (sum(1 for i in iocs["items"] if _within(i.get("collected_at"), since)) if iocs.get("available") else None),
                "top_topics": [{"topic": t, "count": c} for t, c in Counter(x for r in rep for x in r.get("topics") or []).most_common(6)],
                "top_vendors": [{"vendor": t, "count": c} for t, c in Counter(x for r in rep for x in r.get("vendors") or []).most_common(6)],
            }
        out["note"] = ("KEV counts are complete (authoritative catalogue). Report counts cover only sources collected by this "
                       "pipeline since it started running.")
        return out

    # ------------------------------------------------------------------ assemble
    def run(self) -> Dict[str, Any]:
        hosts = set()
        from urllib.parse import urlsplit
        for s in self.sources:
            if s.get("url_env") and not s.get("url"):
                value = os.environ.get(s["url_env"], "").strip()
                if value.startswith("https://"):
                    s["url"] = value
        for s in self.sources:
            if s.get("url"):
                hosts.add(urlsplit(s["url"]).hostname)
        ctx: Dict[str, Any] = {"allowed_hosts": hosts}
        net.configure(hosts)
        self.log(f"ThreatIntFlux collector {__version__} — {_iso(self.now)} (mode: {self.mode})")
        self.log("[06:00] discover publications")
        for s in [x for c in REPORT_CONNECTORS + ("manual",) for x in self._by_connector(c)]:
            self._run(s, ctx)
        self.log("[06:15] collect IOC and vulnerability feeds")
        for name in ("kev", "attack") + IOC_CONNECTORS + ("ghsa", "ransomware_live"):
            for s in self._by_connector(name):
                self._run(s, ctx)
        kev_res = next((self.results[s["id"]] for s in self._by_connector("kev") if s["id"] in self.results), None)
        if kev_res:
            cutoff = (self.now.date() - timedelta(days=KEV_RECENT_DAYS - 1)).isoformat()
            recent = sorted((i for i in kev_res.records if (i["date_added"] or "") >= cutoff), key=lambda i: i["date_added"], reverse=True)
            ctx["epss_cves"] = [i["cve"] for i in recent][:250]
            ctx["nvd_cves"] = [i["cve"] for i in recent]
        self.log("[06:30] normalise, validate and deduplicate (sanity minimums applied per source)")
        self.log("[06:45] correlate and enrich")
        for name in ("epss", "nvd"):
            for s in self._by_connector(name):
                self._run(s if kev_res else {**s, "_skip": "skipped: KEV unavailable this run"}, ctx)
        vulns = self.vulnerabilities()
        attack = self.attack()
        known = {t["id"] for t in (attack or {}).get("techniques") or []}
        kev_all = {i["cve"] for i in kev_res.records} if kev_res else {i["cve"] for i in ((vulns.get("kev") or {}).get("recent") or [])}
        reports = self.reports(known, kev_all)
        self.correlate_actors(attack, reports)
        iocs = self.iocs()
        leak = self.ransomware()
        self.log("[07:00] curate briefing")
        briefing = self.briefing(vulns, reports, iocs, attack, leak)
        observed = Counter(t for r in reports for t in r.get("attack_ids") or [])
        attack_out = None
        if attack:
            attack_out = {**attack, "observed": [{"id": t, "count": c,
                                                   "report_ids": [r["id"] for r in reports if t in (r.get("attack_ids") or [])][:10]}
                                                  for t, c in observed.most_common()]}
        watch = self.watch_sections(vulns, reports, leak)
        for r in reports:
            r.pop("_text", None)
        sources = list(self.status.values())
        for s in sources:
            prev = self.prev_status.get(s["id"])
            if s["status"] == "stale" and prev:
                s["record_count"] = prev.get("record_count")
        history = [h for h in (self.prev.get("history") or {}).get("daily", []) if isinstance(h, dict)]
        today = self.now.astimezone(self.tz).date().isoformat()
        history = [h for h in history if h.get("date") != today]
        kev = vulns.get("kev") or {}
        history.append({
            "date": today, "kev_total": kev.get("total"),
            "kev_added_today": next((d["count"] for d in kev.get("daily_additions") or [] if d["date"] == self.now.date().isoformat()), None),
            "reports_collected": sum(1 for r in reports if _within(r.get("collected_at"), self.now - timedelta(hours=24))),
            "iocs": len(iocs["items"]) if iocs.get("available") else None,
            "sources_ok": sum(1 for s in sources if s["status"] == "ok"),
            "sources_active": sum(1 for s in sources if s["status"] not in ("disabled", "manual", "local_only")),
        })
        history = sorted(history, key=lambda h: h["date"])[-HISTORY_DAYS:]
        self.log("[07:15] assemble snapshot")
        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": _iso(self.now),
            "generator": {"name": "ThreatIntFlux Public collector", "version": __version__, "mode": self.mode},
            "timezone": self.tz_name,
            "previous_generated_at": self.prev.get("generated_at"),
            "stale_after_hours": 36,
            "claim_labels": CLAIM_LABELS,
            "trust_labels": TRUST_LABELS,
            "edition": "local" if self.include_private else "public",
            "ransomware": leak,
            "sources": sources,
            "overview": self.overview(vulns, reports, iocs, attack, sources),
            "briefing": briefing,
            "summaries": self.summaries(vulns, reports, iocs),
            "vulnerabilities": vulns,
            "reports": {"window_days": REPORT_WINDOW_DAYS, "items": reports,
                        "method": ("Titles and links from official and vendor feeds. Summaries are republished only "
                                   "where the licence allows. Duplicate/syndicated coverage is merged; independent "
                                   "sources are kept as supporting evidence.")},
            "iocs": iocs,
            "attack": attack_out,
            "watch": watch,
            "social": {"configured": len(self.watch.get("social_accounts") or []), "items": [],
                       "note": ("No social or researcher accounts are configured. Add public accounts with an official RSS "
                                "endpoint to config/watchlists.json; their posts are shown as unverified claims.")},
            "history": {"daily": history},
        }

    def overview(self, vulns, reports, iocs, attack, sources) -> Dict[str, Any]:
        kev = vulns.get("kev")
        day = self.now - timedelta(hours=24)
        have_iocs = iocs.get("available")
        by_type = iocs.get("counts_by_type") or {}

        def metric(mid: str, label: str, value: Any, method: str, available: bool = True) -> Dict[str, Any]:
            return {"id": mid, "label": label, "value": value if available else None,
                    "status": "ok" if available else "unavailable", "method": method}

        return {"metrics": [
            metric("kev_total", "Known exploited vulnerabilities", (kev or {}).get("total"), "Entries in the CISA KEV catalogue.", bool(kev)),
            metric("kev_recent", f"KEV additions ({KEV_RECENT_DAYS}d)", (kev or {}).get("recent_count"), "CVEs added to KEV in the window (catalogue date).", bool(kev)),
            metric("kev_ransomware", "KEV with known ransomware use", (kev or {}).get("ransomware_known_total"), "KEV entries CISA marks 'Known' ransomware campaign use.", bool(kev)),
            metric("reports_24h", "New reports & advisories (24h)", sum(1 for r in reports if _within(r.get("published_at"), day)),
                   "Deduplicated items with a publication date in the last 24h.", any(s["status"] in ("ok", "stale") and s["category"] in ("government", "vendor", "psirt", "news", "community") for s in sources)),
            metric("reports_30d", f"Reports tracked ({REPORT_WINDOW_DAYS}d)", len(reports), "Deduplicated report clusters in the window.",
                   any(s["status"] in ("ok", "stale") and s["category"] in ("government", "vendor", "psirt", "news", "community") for s in sources)),
            metric("ioc_ips", "Listed IP addresses (7d)", by_type.get("ipv4", 0) + by_type.get("ipv6", 0), "IPs listed by IOC feeds.", have_iocs),
            metric("ioc_urls", "Listed malicious URLs (7d)", by_type.get("url", 0), "URLs listed by IOC feeds.", have_iocs),
            metric("ioc_domains", "Listed domains (7d)", by_type.get("domain", 0), "Domains listed by IOC feeds.", have_iocs),
            metric("ioc_hashes", "Listed file hashes (7d)", sum(by_type.get(t, 0) for t in ("md5", "sha1", "sha256")), "Hashes listed by IOC feeds.", have_iocs),
            metric("actors", "Threat groups (ATT&CK reference)", len((attack or {}).get("groups") or []), "Groups documented in MITRE ATT&CK.", bool(attack)),
            metric("campaigns", "Campaigns (ATT&CK reference)", len((attack or {}).get("campaigns") or []), "Campaigns documented in MITRE ATT&CK.", bool(attack)),
            metric("sources_ok", "Sources healthy", sum(1 for s in sources if s["status"] == "ok"), "Automated sources that succeeded this run."),
            metric("sources_failed", "Collection failures", sum(1 for s in sources if s["status"] in ("failed", "stale")), "Sources that failed this run (stale = last good data kept)."),
        ]}
