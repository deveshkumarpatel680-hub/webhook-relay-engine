import asyncio
import contextlib
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from db import (
    create_event_and_enqueue,
    get_metrics,
    init_db,
    list_deliveries,
    list_subscribers,
    replay_dead_letter_delivery,
    seed_subscribers_from_file,
    upsert_subscriber,
)
from security import TokenBucketRateLimiter
from worker import background_relay_loop, process_due_deliveries


class SubscriberCreate(BaseModel):
    subscriber_id: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=2, max_length=120)
    target_url: str = Field(..., min_length=8)
    secret: str = Field(..., min_length=8)
    event_types: list[str] = Field(..., min_length=1)
    rate_limit_per_sec: int = Field(default=10, ge=1, le=1000)
    active: bool = True


class EventIngestRequest(BaseModel):
    event_type: str = Field(..., min_length=2, max_length=100)
    payload: dict[str, Any]
    max_attempts: int = Field(default=3, ge=1, le=10)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    db_path = getattr(app.state, "db_path", os.getenv("RELAY_DB_PATH", "relay_audit.db"))
    app.state.db_path = db_path
    if not hasattr(app.state, "rate_limiter"):
        app.state.rate_limiter = TokenBucketRateLimiter()

    init_db(db_path)

    auto_seed = getattr(app.state, "auto_seed", os.getenv("RELAY_AUTO_SEED", "1") == "1")
    seed_file = Path("sample_data/subscribers.json")
    if auto_seed and seed_file.exists() and not list_subscribers(db_path):
        seed_subscribers_from_file(db_path, seed_file)

    auto_worker = getattr(app.state, "auto_worker", os.getenv("RELAY_AUTO_WORKER", "1") == "1")
    stop_event = asyncio.Event()
    worker_task: asyncio.Task[None] | None = None

    if auto_worker:
        worker_task = asyncio.create_task(
            background_relay_loop(
                db_path=db_path,
                rate_limiter=app.state.rate_limiter,
                stop_event=stop_event,
                poll_interval=1.0,
            )
        )

    try:
        yield
    finally:
        stop_event.set()
        if worker_task is not None:
            worker_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await worker_task


app = FastAPI(
    title="Webhook Relay Engine",
    description="Fault-tolerant event & webhook delivery broker with HMAC-SHA256 signing, token-bucket rate limiting, exponential backoff retries, and a Dead-Letter Queue.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "db_path": str(app.state.db_path),
    }


@app.get("/metrics")
def metrics() -> dict[str, Any]:
    return get_metrics(app.state.db_path)


@app.get("/subscribers")
def get_subscribers(active_only: bool = Query(default=False)) -> list[dict[str, Any]]:
    rows = list_subscribers(app.state.db_path, active_only=active_only)
    for row in rows:
        row.pop("secret", None)
    return rows


@app.post("/subscribers", status_code=201)
def register_subscriber(body: SubscriberCreate) -> dict[str, Any]:
    return upsert_subscriber(
        db_path=app.state.db_path,
        subscriber_id=body.subscriber_id,
        name=body.name,
        target_url=body.target_url,
        secret=body.secret,
        event_types=body.event_types,
        rate_limit_per_sec=body.rate_limit_per_sec,
        active=body.active,
    )


@app.post("/subscribers/seed")
def seed_subscribers() -> dict[str, Any]:
    count = seed_subscribers_from_file(app.state.db_path, "sample_data/subscribers.json")
    return {"seeded": count}


@app.post("/events", status_code=201)
def ingest_event(
    body: EventIngestRequest,
    idempotency_key: str = Header(..., alias="Idempotency-Key", min_length=1),
) -> Any:
    event, created = create_event_and_enqueue(
        db_path=app.state.db_path,
        event_type=body.event_type,
        payload=body.payload,
        idempotency_key=idempotency_key,
        max_attempts=body.max_attempts,
    )
    if not created:
        return JSONResponse(
            status_code=200,
            content={"created": False, "event": event},
        )
    return {"created": True, "event": event}


@app.post("/worker/dispatch")
async def trigger_dispatch() -> dict[str, int]:
    return await process_due_deliveries(
        db_path=app.state.db_path,
        rate_limiter=app.state.rate_limiter,
    )


@app.get("/deliveries")
def get_deliveries(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
    return list_deliveries(app.state.db_path, status=status)


@app.get("/dlq")
def get_dead_letter_queue() -> list[dict[str, Any]]:
    return list_deliveries(app.state.db_path, status="DEAD_LETTER")


@app.post("/dlq/{delivery_id}/replay")
def replay_dlq_item(delivery_id: int) -> dict[str, Any]:
    replayed = replay_dead_letter_delivery(app.state.db_path, delivery_id)
    if not replayed:
        raise HTTPException(
            status_code=404,
            detail=f"Delivery #{delivery_id} not found in DEAD_LETTER queue.",
        )
    return {"replayed": True, "delivery_id": delivery_id, "status": "PENDING"}
