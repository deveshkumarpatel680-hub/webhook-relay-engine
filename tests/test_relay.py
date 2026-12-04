import asyncio
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from db import (
    create_event_and_enqueue,
    get_metrics,
    list_deliveries,
    replay_dead_letter_delivery,
    seed_subscribers_from_file,
    upsert_subscriber,
)
from main import app
from security import TokenBucketRateLimiter, sign_payload, verify_signature
from worker import compute_backoff_seconds, process_due_deliveries


def test_hmac_signature_generation_and_verification() -> None:
    secret = "whsec_test_secret_123"
    timestamp = "1733000000"
    raw_body = '{"event_id":"evt_01","amount":"499.00"}'

    sig_header = sign_payload(secret=secret, timestamp=timestamp, raw_body=raw_body)
    assert sig_header.startswith(f"t={timestamp},v1=")

    # Valid signature within tolerance window
    assert verify_signature(
        secret=secret,
        signature_header=sig_header,
        raw_body=raw_body,
        tolerance_seconds=300,
        now_ts=1733000120,
    )

    # Tampered payload must fail
    assert not verify_signature(
        secret=secret,
        signature_header=sig_header,
        raw_body='{"event_id":"evt_01","amount":"9999.00"}',
        tolerance_seconds=300,
        now_ts=1733000120,
    )

    # Wrong secret must fail
    assert not verify_signature(
        secret="whsec_wrong_secret",
        signature_header=sig_header,
        raw_body=raw_body,
        tolerance_seconds=300,
        now_ts=1733000120,
    )

    # Expired timestamp outside tolerance window must fail
    assert not verify_signature(
        secret=secret,
        signature_header=sig_header,
        raw_body=raw_body,
        tolerance_seconds=300,
        now_ts=1733000400,
    )


def test_token_bucket_rate_limiter() -> None:
    limiter = TokenBucketRateLimiter()

    assert limiter.allow("sub-1", rate_per_sec=2, now=100.0) is True
    assert limiter.allow("sub-1", rate_per_sec=2, now=100.0) is True
    assert limiter.allow("sub-1", rate_per_sec=2, now=100.0) is False
    assert limiter.retry_after("sub-1", rate_per_sec=2, now=100.0) == 0.5

    # After 1.0 second elapsed, bucket refills 2 tokens
    assert limiter.allow("sub-1", rate_per_sec=2, now=101.0) is True


def test_idempotent_event_ingestion_and_subscriber_routing(tmp_path: Path) -> None:
    db_file = tmp_path / "routing.db"
    seeded = seed_subscribers_from_file(db_file, "sample_data/subscribers.json")
    assert seeded == 2

    # payment.succeeded matches both sub-billing-01 and sub-analytics-02
    evt1, created1 = create_event_and_enqueue(
        db_path=db_file,
        event_type="payment.succeeded",
        payload={"txn_ref": "TXN-5001", "amount": "1499.00"},
        idempotency_key="idem-key-101",
    )
    assert created1 is True
    assert evt1["enqueued_deliveries"] == 2

    # Duplicate Idempotency-Key returns existing event without duplicating deliveries
    evt1_dup, created2 = create_event_and_enqueue(
        db_path=db_file,
        event_type="payment.succeeded",
        payload={"txn_ref": "TXN-5001", "amount": "1499.00"},
        idempotency_key="idem-key-101",
    )
    assert created2 is False
    assert evt1_dup["event_id"] == evt1["event_id"]

    # refund.issued matches only sub-analytics-02
    evt2, created3 = create_event_and_enqueue(
        db_path=db_file,
        event_type="refund.issued",
        payload={"txn_ref": "TXN-4890", "amount": "299.00"},
        idempotency_key="idem-key-102",
    )
    assert created3 is True
    assert evt2["enqueued_deliveries"] == 1

    metrics = get_metrics(db_file)
    assert metrics["total_events"] == 2
    assert metrics["deliveries_by_status"]["PENDING"] == 3


def test_worker_retries_dead_letter_and_replay(tmp_path: Path) -> None:
    db_file = tmp_path / "worker.db"
    secret = "whsec_worker_secret_99"
    upsert_subscriber(
        db_path=db_file,
        subscriber_id="sub-orders",
        name="Orders Consumer",
        target_url="https://example.test/webhook",
        secret=secret,
        event_types=["order.created"],
        rate_limit_per_sec=10,
        active=True,
    )
    create_event_and_enqueue(
        db_path=db_file,
        event_type="order.created",
        payload={"order_id": "ORD-77"},
        idempotency_key="idem-ord-77",
        max_attempts=3,
    )

    assert compute_backoff_seconds(1) == 1
    assert compute_backoff_seconds(2) == 4
    assert compute_backoff_seconds(3) == 16

    # Simulate 3 consecutive HTTP 503 failures -> moves to DEAD_LETTER
    failing_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(503))
    )
    try:
        r1 = asyncio.run(
            process_due_deliveries(
                db_path=db_file,
                client=failing_client,
                now_iso="2099-01-01T00:00:00Z",
            )
        )
        assert r1["RETRYING"] == 1

        r2 = asyncio.run(
            process_due_deliveries(
                db_path=db_file,
                client=failing_client,
                now_iso="2099-01-01T00:01:00Z",
            )
        )
        assert r2["RETRYING"] == 1

        r3 = asyncio.run(
            process_due_deliveries(
                db_path=db_file,
                client=failing_client,
                now_iso="2099-01-01T00:05:00Z",
            )
        )
        assert r3["DEAD_LETTER"] == 1
    finally:
        asyncio.run(failing_client.aclose())

    dlq_items = list_deliveries(db_file, status="DEAD_LETTER")
    assert len(dlq_items) == 1
    delivery_id = dlq_items[0]["delivery_id"]

    # Replay from DLQ and verify HMAC header on successful 200 delivery
    assert replay_dead_letter_delivery(db_file, delivery_id) is True

    captured_headers: dict[str, str] = {}
    captured_body: list[str] = []

    def _success_handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        captured_body.append(request.content.decode("utf-8"))
        return httpx.Response(200, json={"received": True})

    ok_client = httpx.AsyncClient(transport=httpx.MockTransport(_success_handler))
    try:
        r4 = asyncio.run(
            process_due_deliveries(
                db_path=db_file,
                client=ok_client,
                now_iso="2099-01-01T00:10:00Z",
            )
        )
        assert r4["DELIVERED"] == 1
    finally:
        asyncio.run(ok_client.aclose())

    assert len(captured_body) == 1
    parsed_payload = json.loads(captured_body[0])
    assert parsed_payload["event_type"] == "order.created"
    assert verify_signature(
        secret=secret,
        signature_header=captured_headers["x-webhook-signature"],
        raw_body=captured_body[0],
    )


def test_fastapi_endpoints_end_to_end(tmp_path: Path) -> None:
    app.state.db_path = str(tmp_path / "api.db")
    app.state.auto_seed = False
    app.state.auto_worker = False
    app.state.rate_limiter = TokenBucketRateLimiter()

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        sub_resp = client.post(
            "/subscribers",
            json={
                "subscriber_id": "sub-webhook-01",
                "name": "Primary Consumer",
                "target_url": "https://example.test/hooks",
                "secret": "whsec_endpoint_secret",
                "event_types": ["invoice.paid"],
                "rate_limit_per_sec": 5,
                "active": True,
            },
        )
        assert sub_resp.status_code == 201

        subs_list = client.get("/subscribers")
        assert subs_list.status_code == 200
        assert len(subs_list.json()) == 1
        assert "secret" not in subs_list.json()[0]

        evt_resp = client.post(
            "/events",
            headers={"Idempotency-Key": "idem-inv-500"},
            json={"event_type": "invoice.paid", "payload": {"invoice_id": "INV-500"}},
        )
        assert evt_resp.status_code == 201
        assert evt_resp.json()["created"] is True

        dup_resp = client.post(
            "/events",
            headers={"Idempotency-Key": "idem-inv-500"},
            json={"event_type": "invoice.paid", "payload": {"invoice_id": "INV-500"}},
        )
        assert dup_resp.status_code == 200
        assert dup_resp.json()["created"] is False

        deliveries = client.get("/deliveries?status=PENDING")
        assert deliveries.status_code == 200
        assert len(deliveries.json()) == 1

        missing_dlq = client.post("/dlq/999/replay")
        assert missing_dlq.status_code == 404