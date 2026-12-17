"""Outbound HTTP for the collector.

Restricted by design: https only, only hosts that appear in the source registry,
redirects re-checked against the same allowlist, response size capped, and
retries with exponential backoff (honouring Retry-After) for transient failures.
The collector only ever requests a source's own documented endpoint; it never
requests an indicator found inside a feed.
"""
import json
import random
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

from tifcollect import __version__

USER_AGENT = f"ThreatIntFlux-Public-Collector/{__version__} (+https://github.com/; defensive threat intelligence)"
RETRY_STATUS = {429, 500, 502, 503, 504}


class FetchError(Exception):
    """A source could not be retrieved. Messages never contain credentials."""


class _Policy:
    allowed_hosts: set = set()
    min_interval: float = 1.0
    last_request: Dict[str, float] = {}


def configure(hosts: Iterable[str], min_interval: float = 1.0) -> None:
    _Policy.allowed_hosts = {h.lower() for h in hosts if h}
    _Policy.min_interval = min_interval


def _check(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https":
        raise FetchError("only https:// endpoints are allowed")
    if host not in _Policy.allowed_hosts:
        raise FetchError(f"host {host or '?'} is not in the source registry")
    return host


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        _check(newurl)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urlsplit(newurl).hostname != urlsplit(req.full_url).hostname:
            for name in list(new.headers):
                if name.lower() in ("auth-key", "authorization", "apikey", "x-apikey"):
                    del new.headers[name]
        return new


_OPENER = urllib.request.build_opener(_Redirects)


def _throttle(host: str) -> None:
    last = _Policy.last_request.get(host)
    if last is not None:
        wait = _Policy.min_interval - (time.monotonic() - last)
        if wait > 0:
            time.sleep(wait)
    _Policy.last_request[host] = time.monotonic()


def fetch(url: str, *, headers: Optional[Dict[str, str]] = None, data: Optional[bytes] = None,
          timeout: float = 45.0, max_bytes: int = 80_000_000, retries: int = 3,
          secrets: Iterable[str] = ()) -> bytes:
    host = _check(url)
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    request_headers.update(headers or {})
    redact = [s for s in secrets if s]
    attempt = 0
    while True:
        attempt += 1
        _throttle(host)
        req = urllib.request.Request(url, data=data, headers=request_headers, method="POST" if data else "GET")
        try:
            with _OPENER.open(req, timeout=timeout) as response:
                body = response.read(max_bytes + 1)
                if len(body) > max_bytes:
                    raise FetchError(f"response from {host} exceeds {max_bytes} bytes")
                return body
        except urllib.error.HTTPError as exc:
            status = exc.code
            if status in RETRY_STATUS and attempt <= retries:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                delay = float(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt
                time.sleep(min(delay, 60) + random.uniform(0, 0.5))
                continue
            if status in (401, 403):
                raise FetchError(f"{host} refused the request (HTTP {status}); check credentials or access") from None
            raise FetchError(f"{host} returned HTTP {status}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            if isinstance(exc, FetchError):
                raise
            if "Tunnel connection failed" in str(getattr(exc, "reason", "")):
                raise FetchError(f"egress to {host} is blocked by the network policy of this environment") from None
            if attempt <= retries:
                time.sleep(2 ** attempt + random.uniform(0, 0.5))
                continue
            reason = getattr(exc, "reason", exc)
            message = f"could not reach {host} ({type(reason).__name__})"
            for secret in redact:
                message = message.replace(secret, "***")
            raise FetchError(message) from None


def fetch_json(url: str, **kwargs: Any) -> Any:
    body = fetch(url, **kwargs)
    try:
        return json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FetchError(f"{urlsplit(url).hostname} did not return valid JSON") from exc
