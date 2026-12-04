import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def init_db(db_path: str | Path = "relay_audit.db") -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS subscribers (
                subscriber_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                target_url TEXT NOT NULL,
                secret TEXT NOT NULL,
                event_types TEXT NOT NULL,
                rate_limit_per_sec INTEGER NOT NULL DEFAULT 10,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                idempotency_key TEXT UNIQUE NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS deliveries (
                delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                subscriber_id TEXT NOT NULL,
                status TEXT NOT NULL,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                next_attempt_at TEXT NOT NULL,
                last_http_status INTEGER,
                last_error TEXT,
                delivered_at TEXT,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (event_id) REFERENCES events(event_id) ON DELETE CASCADE,
                FOREIGN KEY (subscriber_id) REFERENCES subscribers(subscriber_id) ON DELETE CASCADE
            );
            """
        )
        conn.commit()


def upsert_subscriber(
    db_path: str | Path,
    subscriber_id: str,
    name: str,
    target_url: str,
    secret: str,
    event_types: list[str],
    rate_limit_per_sec: int = 10,
    active: bool = True,
) -> dict[str, Any]:
    init_db(db_path)
    now = utc_now_iso()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO subscribers (
                subscriber_id, name, target_url, secret, event_types,
                rate_limit_per_sec, active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(subscriber_id) DO UPDATE SET
                name = excluded.name,
                target_url = excluded.target_url,
                secret = excluded.secret,
                event_types = excluded.event_types,
                rate_limit_per_sec = excluded.rate_limit_per_sec,
                active = excluded.active;
            """,
            (
                subscriber_id,
                name,
                target_url,
                secret,
                json.dumps(event_types),
                rate_limit_per_sec,
                1 if active else 0,
                now,
            ),
        )
        conn.commit()

    return {
        "subscriber_id": subscriber_id,
        "name": name,
        "target_url": target_url,
        "event_types": event_types,
        "rate_limit_per_sec": rate_limit_per_sec,
        "active": active,
    }


def seed_subscribers_from_file(db_path: str | Path, json_path: str | Path) -> int:
    path = Path(json_path)
    if not path.exists():
        raise FileNotFoundError(f"Subscriber seed file not found: {path}")

    entries = json.loads(path.read_text(encoding="utf-8"))
    for entry in entries:
        upsert_subscriber(
            db_path=db_path,
            subscriber_id=entry["subscriber_id"],
            name=entry["name"],
            target_url=entry["target_url"],
            secret=entry["secret"],
            event_types=entry["event_types"],
            rate_limit_per_sec=int(entry.get("rate_limit_per_sec", 10)),
            active=bool(entry.get("active", True)),
        )
    return len(entries)


def list_subscribers(db_path: str | Path, active_only: bool = False) -> list[dict[str, Any]]:
    init_db(db_path)
    query = "SELECT * FROM subscribers"
    if active_only:
        query += " WHERE active = 1"
    query += " ORDER BY subscriber_id ASC;"

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(query).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["event_types"] = json.loads(item["event_types"])
        item["active"] = bool(item["active"])
        results.append(item)
    return results


def create_event_and_enqueue(
    db_path: str | Path,
    event_type: str,
    payload: dict[str, Any],
    idempotency_key: str,
    max_attempts: int = 3,
) -> tuple[dict[str, Any], bool]:
    """Insert an idempotent event and enqueue deliveries for matching active subscribers."""
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        existing = conn.execute(
            "SELECT * FROM events WHERE idempotency_key = ?;",
            (idempotency_key,),
        ).fetchone()
        if existing is not None:
            event_dict = dict(existing)
            event_dict["payload"] = json.loads(event_dict.pop("payload_json"))
            return event_dict, False

        event_id = f"evt_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)

        conn.execute(
            """
            INSERT INTO events (event_id, idempotency_key, event_type, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?);
            """,
            (event_id, idempotency_key, event_type, payload_json, now),
        )

        sub_rows = conn.execute("SELECT * FROM subscribers WHERE active = 1;").fetchall()
        enqueued = 0
        for sub in sub_rows:
            subscribed_types = json.loads(sub["event_types"])
            if event_type in subscribed_types or "*" in subscribed_types:
                conn.execute(
                    """
                    INSERT INTO deliveries (
                        event_id, subscriber_id, status, attempt_count,
                        max_attempts, next_attempt_at, updated_at
                    ) VALUES (?, ?, 'PENDING', 0, ?, ?, ?);
                    """,
                    (event_id, sub["subscriber_id"], max_attempts, now, now),
                )
                enqueued += 1

        conn.commit()

    return {
        "event_id": event_id,
        "idempotency_key": idempotency_key,
        "event_type": event_type,
        "payload": payload,
        "created_at": now,
        "enqueued_deliveries": enqueued,
    }, True


def get_due_deliveries(db_path: str | Path, now_iso: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    init_db(db_path)
    cutoff = now_iso or utc_now_iso()
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT
                d.*,
                e.event_type,
                e.payload_json,
                e.idempotency_key,
                s.target_url,
                s.secret,
                s.rate_limit_per_sec,
                s.active AS subscriber_active
            FROM deliveries d
            JOIN events e ON d.event_id = e.event_id
            JOIN subscribers s ON d.subscriber_id = s.subscriber_id
            WHERE d.status IN ('PENDING', 'RETRYING')
              AND d.next_attempt_at <= ?
            ORDER BY d.delivery_id ASC
            LIMIT ?;
            """,
            (cutoff, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def update_delivery_attempt(
    db_path: str | Path,
    delivery_id: int,
    status: str,
    attempt_count: int,
    next_attempt_at: str,
    last_http_status: int | None = None,
    last_error: str | None = None,
    delivered_at: str | None = None,
) -> None:
    now = utc_now_iso()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            UPDATE deliveries
            SET status = ?,
                attempt_count = ?,
                next_attempt_at = ?,
                last_http_status = ?,
                last_error = ?,
                delivered_at = ?,
                updated_at = ?
            WHERE delivery_id = ?;
            """,
            (
                status,
                attempt_count,
                next_attempt_at,
                last_http_status,
                last_error,
                delivered_at,
                now,
                delivery_id,
            ),
        )
        conn.commit()


def list_deliveries(db_path: str | Path, status: str | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        if status:
            rows = conn.execute(
                "SELECT * FROM deliveries WHERE status = ? ORDER BY delivery_id DESC;",
                (status,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM deliveries ORDER BY delivery_id DESC;").fetchall()
    return [dict(row) for row in rows]


def replay_dead_letter_delivery(db_path: str | Path, delivery_id: int) -> bool:
    init_db(db_path)
    now = utc_now_iso()
    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE deliveries
            SET status = 'PENDING',
                attempt_count = 0,
                next_attempt_at = ?,
                last_error = NULL,
                updated_at = ?
            WHERE delivery_id = ? AND status = 'DEAD_LETTER';
            """,
            (now, now, delivery_id),
        )
        conn.commit()
        return cursor.rowcount > 0


def get_metrics(db_path: str | Path) -> dict[str, Any]:
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        sub_count = conn.execute("SELECT COUNT(*) FROM subscribers;").fetchone()[0]
        evt_count = conn.execute("SELECT COUNT(*) FROM events;").fetchone()[0]
        status_rows = conn.execute(
            "SELECT status, COUNT(*) FROM deliveries GROUP BY status;"
        ).fetchall()

    return {
        "total_subscribers": sub_count,
        "total_events": evt_count,
        "deliveries_by_status": {row[0]: row[1] for row in status_rows},
    }