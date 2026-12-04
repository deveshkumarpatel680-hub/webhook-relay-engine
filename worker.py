import asyncio
import json
import math
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from db import (
    get_due_deliveries,
    update_delivery_attempt,
    utc_now_iso,
)
from security import TokenBucketRateLimiter, sign_payload


def compute_backoff_seconds(attempt_count: int, base_delay: int = 1) -> int:
    """Return exponential backoff delay in seconds: 1s -> 4s -> 16s."""
    exponent = max(0, attempt_count - 1)
    return base_delay * (4**exponent)


def _future_iso(seconds: float) -> str:
    step = max(1, math.ceil(seconds))
    target = datetime.now(timezone.utc) + timedelta(seconds=step)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


async def deliver_single_record(
    db_path: str | Path,
    delivery: dict[str, Any],
    client: httpx.AsyncClient,
    rate_limiter: TokenBucketRateLimiter,
    base_backoff_sec: int = 1,
) -> str:
    delivery_id = int(delivery["delivery_id"])
    subscriber_id = str(delivery["subscriber_id"])

    if not delivery.get("subscriber_active"):
        update_delivery_attempt(
            db_path=db_path,
            delivery_id=delivery_id,
            status="DEAD_LETTER",
            attempt_count=int(delivery["attempt_count"]),
            next_attempt_at=utc_now_iso(),
            last_error="Subscriber is inactive.",
        )
        return "DEAD_LETTER"

    rate_limit = int(delivery.get("rate_limit_per_sec", 10))
    if not rate_limiter.allow(subscriber_id, rate_limit):
        wait_sec = rate_limiter.retry_after(subscriber_id, rate_limit)
        update_delivery_attempt(
            db_path=db_path,
            delivery_id=delivery_id,
            status=str(delivery["status"]),
            attempt_count=int(delivery["attempt_count"]),
            next_attempt_at=_future_iso(wait_sec),
            last_http_status=delivery.get("last_http_status"),
            last_error=f"Rate limit exceeded; deferred for {wait_sec}s.",
        )
        return "RATE_LIMITED"

    timestamp = str(int(time.time()))
    envelope = {
        "event_id": delivery["event_id"],
        "event_type": delivery["event_type"],
        "data": json.loads(delivery["payload_json"]),
    }
    raw_body = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
    signature = sign_payload(
        secret=str(delivery["secret"]),
        timestamp=timestamp,
        raw_body=raw_body,
    )

    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Event": str(delivery["event_type"]),
        "X-Webhook-Event-Id": str(delivery["event_id"]),
        "X-Webhook-Delivery-Id": str(delivery_id),
        "X-Webhook-Signature": signature,
    }

    attempt = int(delivery["attempt_count"]) + 1
    max_attempts = int(delivery["max_attempts"])

    try:
        response = await client.post(
            str(delivery["target_url"]),
            content=raw_body,
            headers=headers,
        )
        if 200 <= response.status_code < 300:
            now = utc_now_iso()
            update_delivery_attempt(
                db_path=db_path,
                delivery_id=delivery_id,
                status="DELIVERED",
                attempt_count=attempt,
                next_attempt_at=now,
                last_http_status=response.status_code,
                last_error=None,
                delivered_at=now,
            )
            return "DELIVERED"

        error_msg = f"HTTP {response.status_code}"
        if attempt >= max_attempts:
            update_delivery_attempt(
                db_path=db_path,
                delivery_id=delivery_id,
                status="DEAD_LETTER",
                attempt_count=attempt,
                next_attempt_at=utc_now_iso(),
                last_http_status=response.status_code,
                last_error=error_msg,
            )
            return "DEAD_LETTER"

        delay = compute_backoff_seconds(attempt, base_delay=base_backoff_sec)
        update_delivery_attempt(
            db_path=db_path,
            delivery_id=delivery_id,
            status="RETRYING",
            attempt_count=attempt,
            next_attempt_at=_future_iso(delay),
            last_http_status=response.status_code,
            last_error=error_msg,
        )
        return "RETRYING"

    except (httpx.RequestError, httpx.TimeoutException) as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
        if attempt >= max_attempts:
            update_delivery_attempt(
                db_path=db_path,
                delivery_id=delivery_id,
                status="DEAD_LETTER",
                attempt_count=attempt,
                next_attempt_at=utc_now_iso(),
                last_http_status=None,
                last_error=error_msg,
            )
            return "DEAD_LETTER"

        delay = compute_backoff_seconds(attempt, base_delay=base_backoff_sec)
        update_delivery_attempt(
            db_path=db_path,
            delivery_id=delivery_id,
            status="RETRYING",
            attempt_count=attempt,
            next_attempt_at=_future_iso(delay),
            last_http_status=None,
            last_error=error_msg,
        )
        return "RETRYING"


async def process_due_deliveries(
    db_path: str | Path = "relay_audit.db",
    rate_limiter: TokenBucketRateLimiter | None = None,
    client: httpx.AsyncClient | None = None,
    base_backoff_sec: int = 1,
    now_iso: str | None = None,
    limit: int = 50,
) -> dict[str, int]:
    limiter = rate_limiter or TokenBucketRateLimiter()
    due = get_due_deliveries(db_path=db_path, now_iso=now_iso, limit=limit)
    summary = {
        "processed": 0,
        "DELIVERED": 0,
        "RETRYING": 0,
        "DEAD_LETTER": 0,
        "RATE_LIMITED": 0,
    }
    if not due:
        return summary

    owns_client = client is None
    active_client = client or httpx.AsyncClient(timeout=5.0)
    try:
        for delivery in due:
            outcome = await deliver_single_record(
                db_path=db_path,
                delivery=delivery,
                client=active_client,
                rate_limiter=limiter,
                base_backoff_sec=base_backoff_sec,
            )
            summary["processed"] += 1
            if outcome in summary:
                summary[outcome] += 1
    finally:
        if owns_client:
            await active_client.aclose()

    return summary


async def background_relay_loop(
    db_path: str | Path,
    rate_limiter: TokenBucketRateLimiter,
    stop_event: asyncio.Event,
    poll_interval: float = 1.0,
) -> None:
    while not stop_event.is_set():
        await process_due_deliveries(db_path=db_path, rate_limiter=rate_limiter)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=poll_interval)
        except asyncio.TimeoutError:
            continue