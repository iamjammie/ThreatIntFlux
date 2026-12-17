"""Fixed-window rate limiting backed by Redis, with an in-process fallback."""
import hashlib
import logging
import threading
import time
from typing import Callable, Dict, Optional, Tuple

from fastapi import HTTPException, Request, status

from app.config import get_settings

log = logging.getLogger(__name__)
settings = get_settings()


class RateLimiter:
    def __init__(self, redis_url: str) -> None:
        self._redis = None
        self._memory: Dict[str, Tuple[int, int]] = {}
        self._lock = threading.Lock()
        if redis_url and not settings.tasks_inline:
            try:
                import redis

                self._redis = redis.Redis.from_url(redis_url, socket_timeout=1, socket_connect_timeout=1)
            except Exception:  # pragma: no cover - misconfiguration
                log.warning("rate limiter: Redis unavailable, using in-process counters")

    def hit(self, key: str, limit: int, window: int = 60) -> Tuple[bool, int]:
        """Record one request. Returns (allowed, seconds_until_reset)."""
        now = int(time.time())
        bucket = now // window
        retry_after = window - (now % window)
        full_key = f"rl:{key}:{bucket}"
        count: Optional[int] = None
        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                pipe.incr(full_key)
                pipe.expire(full_key, window + 5)
                count = int(pipe.execute()[0])
            except Exception:
                count = None  # fall through to the local counter rather than failing open
        if count is None:
            with self._lock:
                stored_bucket, stored = self._memory.get(key, (bucket, 0))
                count = stored + 1 if stored_bucket == bucket else 1
                self._memory[key] = (bucket, count)
                if len(self._memory) > 50_000:
                    self._memory = {k: v for k, v in self._memory.items() if v[0] == bucket}
        return count <= limit, retry_after

    def reset(self) -> None:
        with self._lock:
            self._memory.clear()


limiter = RateLimiter(settings.redis_url)


def client_ip(request: Request) -> str:
    if settings.trust_forwarded_for:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[-1].strip()[:64]
    return request.client.host if request.client else "unknown"


def _identity(request: Request) -> str:
    auth = request.headers.get("authorization")
    if auth:
        return "t:" + hashlib.sha256(auth.encode("utf-8")).hexdigest()[:24]
    return "ip:" + client_ip(request)


def enforce(key: str, limit: int) -> None:
    allowed, retry_after = limiter.hit(key, limit)
    if not allowed:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Rate limit exceeded",
                            headers={"Retry-After": str(retry_after)})


def rate_limit(bucket: str, limit_setting: str) -> Callable[[Request], None]:
    """Dependency factory; the limit is read from settings so it stays configurable."""

    def dependency(request: Request) -> None:
        enforce(f"{bucket}:{_identity(request)}", getattr(settings, limit_setting))

    return dependency
