# Webhook Relay Engine (`webhook-relay-engine`)

An asynchronous, fault-tolerant event and webhook delivery broker built with **FastAPI**, **`asyncio`**, **`httpx`**, **SQLite**, and **GitHub Actions CI**. The service ingests idempotent events, routes payloads to subscribed consumers, signs outbound requests with **HMAC-SHA256**, enforces per-subscriber **token-bucket rate limits**, retries transient failures with **exponential backoff**, and isolates exhausted deliveries in a replayable **Dead-Letter Queue (DLQ)**.

---

## API & Delivery Previews

### Interactive OpenAPI / Swagger Endpoints
![Webhook Relay Engine Swagger UI](screenshots/swagger_endpoints.png)

### Idempotent Event Ingestion & Delivery Audit Response
![Event Ingestion and Delivery Audit](screenshots/event_delivery_response.png)

---

## Architecture & Reliability Guarantees

| Mechanism | Implementation Details |
| :--- | :--- |
| **Idempotent Ingestion** | `POST /events` requires an `Idempotency-Key` header; duplicate retries return HTTP `200` with the existing `event_id` without enqueueing duplicate webhook deliveries. |
| **HMAC-SHA256 Signing** | Outbound deliveries include `X-Webhook-Signature: t=<unix_ts>,v1=<hex_digest>` computed over `<timestamp>.<raw_json_body>` with constant-time `hmac.compare_digest` verification and replay-window validation. |
| **Token-Bucket Limiter** | `TokenBucketRateLimiter` throttles outbound dispatches per subscriber (`rate_limit_per_sec`), deferring excess deliveries cleanly without dropping events. |
| **Exponential Backoff** | Failed HTTP `5xx` or network timeout attempts transition to `RETRYING` with `1s -> 4s -> 16s` backoff intervals (`base_delay * 4^(attempt - 1)`). |
| **Dead-Letter Queue** | Deliveries reaching `max_attempts` transition to `DEAD_LETTER` and can be inspected via `GET /dlq` or re-queued via `POST /dlq/{delivery_id}/replay`. |

---

## REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service liveness check and active SQLite database path. |
| `GET` | `/metrics` | Aggregate subscriber, event, and delivery status counts. |
| `GET` | `/subscribers` | List registered webhook consumers (secrets redacted). |
| `POST` | `/subscribers` | Register or update a webhook subscriber and subscribed `event_types`. |
| `POST` | `/subscribers/seed` | Seed default subscribers from `sample_data/subscribers.json`. |
| `POST` | `/events` | Ingest an event with `Idempotency-Key` header and enqueue deliveries. |
| `POST` | `/worker/dispatch` | Manually trigger an immediate async dispatch cycle for due deliveries. |
| `GET` | `/deliveries` | Audit delivery attempts (optional `?status=PENDING\|DELIVERED\|RETRYING\|DEAD_LETTER`). |
| `GET` | `/dlq` | List all failed deliveries currently in the Dead-Letter Queue. |
| `POST` | `/dlq/{delivery_id}/replay` | Reset a `DEAD_LETTER` delivery back to `PENDING` for immediate retry. |

---

## Project Structure

```text
webhook-relay-engine/
├── .github/
│   └── workflows/
│       └── ci.yml                  # Automated GitHub Actions pytest workflow
├── sample_data/
│   ├── subscribers.json            # Sample webhook consumer configurations
│   └── sample_events.json          # Sample event payloads for manual testing
├── tests/
│   └── test_relay.py               # Unit & integration tests (HMAC, limiter, retries, API)
├── screenshots/
│   ├── swagger_endpoints.png       # OpenAPI route overview preview
│   └── event_delivery_response.png # Event ingestion & delivery audit preview
├── db.py                           # SQLite persistence for subscribers, events & deliveries
├── security.py                     # HMAC-SHA256 signer/verifier & token-bucket rate limiter
├── worker.py                       # Async httpx dispatcher with exponential backoff retries
├── main.py                         # FastAPI application, background worker lifespan & routes
├── requirements.txt                # Project dependencies
└── README.md                       # Architecture, API reference, and quickstart guide
```

---

## Quickstart & Testing

### 1. Set Up Virtual Environment & Install Dependencies
```bash
git clone [https://github.com/deveshkumarpatel680-hub/webhook-relay-engine.git](https://github.com/deveshkumarpatel680-hub/webhook-relay-engine.git)
cd webhook-relay-engine
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
```

### 2. Start the FastAPI Relay Server
```bash
python -m uvicorn main:app --reload
```
Open `http://127.0.0.1:8000/docs` in your browser to explore the interactive Swagger UI.

### 3. Run Automated Tests
```bash
python -m pytest -v
```
Every push and pull request targeting `main` automatically runs this test suite via `.github/workflows/ci.yml`.