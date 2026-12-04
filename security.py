import hashlib
import hmac
import time
from dataclasses import dataclass


def sign_payload(secret: str, timestamp: str, raw_body: str) -> str:
    """Create a Stripe-style HMAC-SHA256 signature header: t=<ts>,v1=<hex>."""
    signed_content = f"{timestamp}.{raw_body}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_signature(
    secret: str,
    signature_header: str,
    raw_body: str,
    tolerance_seconds: int = 300,
    now_ts: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature and optional replay timestamp window."""
    if not signature_header:
        return False

    parts: dict[str, str] = {}
    for item in signature_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k] = v

    timestamp = parts.get("t")
    provided_sig = parts.get("v1")
    if not timestamp or not provided_sig:
        return False

    try:
        ts_int = int(timestamp)
    except ValueError:
        return False

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current_ts - ts_int) > tolerance_seconds:
        return False

    expected_header = sign_payload(secret=secret, timestamp=timestamp, raw_body=raw_body)
    expected_sig = expected_header.split("v1=", 1)[1]
    return hmac.compare_digest(expected_sig, provided_sig)


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketRateLimiter:
    """In-memory per-subscriber token-bucket rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, _Bucket] = {}

    def _refill(self, subscriber_id: str, rate_per_sec: int, now: float) -> _Bucket:
        capacity = float(max(1, rate_per_sec))
        bucket = self._buckets.get(subscriber_id)
        if bucket is None:
            bucket = _Bucket(tokens=capacity, last_refill=now)
            self._buckets[subscriber_id] = bucket
            return bucket

        elapsed = max(0.0, now - bucket.last_refill)
        bucket.tokens = min(capacity, bucket.tokens + elapsed * rate_per_sec)
        bucket.last_refill = now
        return bucket

    def allow(self, subscriber_id: str, rate_per_sec: int, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        bucket = self._refill(subscriber_id, rate_per_sec, current)
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return True
        return False

    def retry_after(self, subscriber_id: str, rate_per_sec: int, now: float | None = None) -> float:
        current = time.monotonic() if now is None else now
        bucket = self._refill(subscriber_id, rate_per_sec, current)
        if bucket.tokens >= 1.0:
            return 0.0
        rate = max(1, rate_per_sec)
        return round((1.0 - bucket.tokens) / rate, 3)
    