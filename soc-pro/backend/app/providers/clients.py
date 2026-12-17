"""HTTP clients for the reputation providers.

These call the providers' *lookup* APIs only. ThreatIntFlux never requests the
indicator itself, never submits a URL or file for scanning or detonation and
never downloads samples.
"""
import base64
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx

from app.config import get_settings
from app.normalization import HASH_TYPES, IP_TYPES
from app.providers import parsing
from app.scoring import SourceResult

settings = get_settings()

PROVIDERS = ("virustotal", "abuseipdb", "urlhaus", "otx")
# Which stored credential each provider uses.
CREDENTIAL = {"virustotal": "virustotal", "abuseipdb": "abuseipdb", "urlhaus": "abusech", "otx": "otx"}
SUPPORTED = {
    "virustotal": {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"},
    "abuseipdb": {"ipv4", "ipv6"},
    "urlhaus": {"ipv4", "domain", "url", "md5", "sha256"},
    "otx": {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"},
}
LABELS = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "urlhaus": "URLhaus", "otx": "AlienVault OTX"}


class ProviderError(Exception):
    """Lookup failed. The message is safe to show to analysts (never contains the key)."""


def _json(response: httpx.Response, provider: str) -> Dict[str, Any]:
    if response.status_code in (401, 403):
        raise ProviderError(f"{LABELS[provider]} rejected the API key (HTTP {response.status_code})")
    if response.status_code == 429:
        raise ProviderError(f"{LABELS[provider]} rate limit or quota reached (HTTP 429)")
    if response.status_code >= 400:
        raise ProviderError(f"{LABELS[provider]} returned HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise ProviderError(f"{LABELS[provider]} returned a non-JSON response") from exc
    if not isinstance(data, dict):
        raise ProviderError(f"{LABELS[provider]} returned an unexpected response")
    return data


def _virustotal(client: httpx.Client, ind_type: str, value: str, key: str) -> SourceResult:
    if ind_type in IP_TYPES:
        path = f"ip_addresses/{value}"
    elif ind_type == "domain":
        path = f"domains/{value}"
    elif ind_type == "url":
        # Report lookup by URL identifier; this does NOT submit the URL for scanning.
        url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
        path = f"urls/{url_id}"
    else:
        path = f"files/{value}"
    response = client.get(f"https://www.virustotal.com/api/v3/{path}",
                          headers={"x-apikey": key, "Accept": "application/json"})
    if response.status_code == 404:
        return SourceResult(source="virustotal", status="not_found")
    return parsing.parse_virustotal(ind_type, _json(response, "virustotal"), settings.vt_malicious_threshold)


def _abuseipdb(client: httpx.Client, ind_type: str, value: str, key: str) -> SourceResult:
    response = client.get("https://api.abuseipdb.com/api/v2/check",
                          params={"ipAddress": value, "maxAgeInDays": "90"},
                          headers={"Key": key, "Accept": "application/json"})
    return parsing.parse_abuseipdb(_json(response, "abuseipdb"), settings.abuseipdb_malicious_threshold,
                                   settings.abuseipdb_suspicious_threshold)


def _urlhaus(client: httpx.Client, ind_type: str, value: str, key: str) -> SourceResult:
    base = "https://urlhaus-api.abuse.ch/v1"
    if ind_type == "url":
        kind, endpoint, data = "url", "url", {"url": value}
    elif ind_type in ("domain", "ipv4"):
        kind, endpoint, data = "host", "host", {"host": value}
    else:
        kind, endpoint, data = "payload", "payload", {f"{ind_type}_hash": value}
    response = client.post(f"{base}/{endpoint}/", data=data, headers={"Auth-Key": key, "Accept": "application/json"})
    return parsing.parse_urlhaus(kind, _json(response, "urlhaus"))


def _otx(client: httpx.Client, ind_type: str, value: str, key: str) -> SourceResult:
    section = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "url"}.get(ind_type, "file")
    response = client.get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general",
                          headers={"X-OTX-API-KEY": key, "Accept": "application/json"})
    if response.status_code == 404:
        return SourceResult(source="otx", status="not_found")
    gui_section = {"IPv4": "ip", "IPv6": "ip"}.get(section, section)
    return parsing.parse_otx(ind_type, value, _json(response, "otx"), gui_section)


_LOOKUPS = {"virustotal": _virustotal, "abuseipdb": _abuseipdb, "urlhaus": _urlhaus, "otx": _otx}


def lookup(provider: str, ind_type: str, value: str, api_key: str,
           client: Optional[httpx.Client] = None) -> SourceResult:
    """Query one provider. Raises ProviderError on any failure."""
    if ind_type not in SUPPORTED[provider]:
        raise ProviderError(f"{LABELS[provider]} does not support {ind_type} indicators")
    own_client = client is None
    http = client or httpx.Client(timeout=settings.provider_timeout_seconds, follow_redirects=False,
                                  headers={"User-Agent": "ThreatIntFlux/1.0"})
    try:
        return _LOOKUPS[provider](http, ind_type, value, api_key)
    except httpx.TimeoutException as exc:
        raise ProviderError(f"{LABELS[provider]} request timed out") from exc
    except httpx.HTTPError as exc:
        raise ProviderError(f"{LABELS[provider]} request failed ({type(exc).__name__})") from exc
    except parsing.ProviderResponseError as exc:
        raise ProviderError(str(exc)) from exc
    finally:
        if own_client:
            http.close()
