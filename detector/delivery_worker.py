
import json
import os
import re
import time
import sqlite3

from pathlib import Path
from urllib.request import Request, urlopen

EVENT_FILE = Path(os.getenv(
    "EVENT_INPUT", "/events/events.jsonl"
))

DB_FILE = os.getenv(
    "ANALYSIS_DB", "/output/analysis.db"
)

WEBHOOK_URL = os.environ["N8N_WEBHOOK_URL"]
WEBHOOK_TOKEN = os.environ["N8N_WEBHOOK_TOKEN"]

Path(DB_FILE).parent.mkdir(
    parents=True, exist_ok=True
)

db = sqlite3.connect(DB_FILE)

db.execute("""
CREATE TABLE IF NOT EXISTS analyses (
    event_id TEXT PRIMARY KEY,
    result TEXT,
    analyzed_at TEXT DEFAULT CURRENT_TIMESTAMP
)
""")

db.execute("""
CREATE TABLE IF NOT EXISTS failures (
    event_id TEXT PRIMARY KEY,
    attempts INTEGER DEFAULT 0,
    retry_at REAL DEFAULT 0
)
""")

db.commit()


# Lab-only evidence forwarding. Redaction is best effort, not a DLP guarantee.
SENSITIVE = re.compile(r"password|passwd|token|secret|api[-_]?key|authorization|cookie|session", re.I)
PAIR = re.compile(r"(?i)([\"']?(?:password|passwd|token|secret|api[-_]?key|authorization|cookie|session)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^&\s,}]+)")

def sanitize(event):
    truncated = False
    def clean(value):
        nonlocal truncated
        if isinstance(value, dict):
            return {k: '[REDACTED]' if SENSITIVE.search(k) else clean(v) for k,v in value.items()}
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, str):
            value = PAIR.sub(r'\1[REDACTED]', value)
            if len(value)>12000:
                truncated=True
                value=value[:12000]
        return value
    result=clean(event)
    result['evidence_truncated']=truncated
    return result


def already_analyzed(event_id):

    row = db.execute(
        "SELECT 1 FROM analyses WHERE event_id=?",
        (event_id,)
    ).fetchone()

    return row is not None


def retry_allowed(event_id):

    row = db.execute("""
        SELECT attempts, retry_at
        FROM failures WHERE event_id=?
    """, (event_id,)).fetchone()

    if row is None:
        return True

    attempts, retry_at = row

    return attempts < 5 and time.time() >= retry_at


def record_failure(event_id):

    row = db.execute("""
        SELECT attempts FROM failures
        WHERE event_id=?
    """, (event_id,)).fetchone()

    attempts = (row[0] if row else 0) + 1

    delay = min(30 * 2 ** (attempts - 1), 300)

    db.execute("""
        INSERT OR REPLACE INTO failures
        VALUES (?, ?, ?)
    """, (
        event_id,
        attempts,
        time.time() + delay
    ))

    db.commit()


def send_event(event):

    payload = sanitize(event)

    req = Request(
        WEBHOOK_URL,
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Token": WEBHOOK_TOKEN
        },
        method="POST"
    )

    with urlopen(req, timeout=600) as response:
        result = json.loads(response.read())

    if result.get("event_id") != event["event_id"]:
        raise ValueError("Event ID mismatch")

    if result.get("accepted") is not True:
        raise ValueError("Event not accepted")

    # Test awal boleh mengembalikan acknowledgement.
    # Fase AI wajib memiliki field analysis.
    if os.getenv("REQUIRE_ANALYSIS", "false") == "true":
        analysis = result.get("analysis")

        if not isinstance(analysis, dict):
            raise ValueError("Missing analysis")

        if analysis.get("verdict") not in {
            "benign", "suspicious",
            "malicious", "unknown"
        }:
            raise ValueError("Invalid verdict")

        if analysis.get("recommended_action") not in {
            "no_change", "monitor",
            "manual_review", "propose_rule"
        }:
            raise ValueError("Invalid action")

    db.execute("""
        INSERT OR REPLACE INTO analyses
        (event_id, result)
        VALUES (?, ?)
    """, (
        event["event_id"],
        json.dumps(result)
    ))

    db.execute(
        "DELETE FROM failures WHERE event_id=?",
        (event["event_id"],)
    )

    db.commit()

    print("Processed:", event["event_id"], flush=True)


def process_file():

    if not EVENT_FILE.exists():
        return

    with EVENT_FILE.open(encoding="utf-8") as file:

        for line in file:

            if not line.endswith("\n"):
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            category = (event.get("classification") or {}).get(
                "category", "unknown"
            )

            if category not in ("normal","detected"):
                continue

            event_id = event.get("event_id")

            if not isinstance(event_id, str) or not event_id:
                continue

            if already_analyzed(event_id):
                continue

            if not retry_allowed(event_id):
                continue

            try:
                send_event(event)

            except Exception as exc:
                record_failure(event_id)

                print(
                    "Delivery failed:",
                    event_id,
                    type(exc).__name__,
		    str(exc),
                    flush=True
                )

                # Hindari membanjiri layanan saat gagal.
                break


if __name__ == "__main__":
    while True:
        process_file()
        time.sleep(3)
