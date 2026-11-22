import json
import logging
import os
import re
import sys
import time
from pathlib import Path

from log_parser import parse_json_line
from event_filter import classify_event


AUDIT_FILE = Path(os.getenv("AUDIT_FILE", "waf-logs/audit.log"))
OUTPUT_FILE = Path(os.getenv("EVENT_OUTPUT", "detector/output/events.jsonl"))
CHECKPOINT_FILE = Path(os.getenv("CHECKPOINT_FILE", "detector/output/checkpoint.json"))

POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "1"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("waf-daemon")


def load_seen_ids():
    seen_ids = set()

    if OUTPUT_FILE.exists():
        with OUTPUT_FILE.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line)
                    event_id = event.get("event_id")
                    if event_id:
                        seen_ids.add(event_id)
                except json.JSONDecodeError:
                    logger.warning("Skipping malformed output record")

    logger.info("Loaded %s existing event IDs", len(seen_ids))
    return seen_ids


def load_checkpoint():
    if not CHECKPOINT_FILE.exists():
        return {}

    try:
        with CHECKPOINT_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if "files" in data:
            return {
                str(inode): int(offset)
                for inode, offset in data["files"].items()
            }

        inode = data.get("inode")
        offset = int(data.get("offset", 0))

        return {str(inode): offset} if inode is not None else {}

    except (json.JSONDecodeError, ValueError, TypeError):
        logger.exception("Invalid checkpoint; starting from beginning")
        return {}


def save_checkpoint(checkpoints):
    CHECKPOINT_FILE.parent.mkdir(parents=True, exist_ok=True)
    temp_file = CHECKPOINT_FILE.with_suffix(".tmp")

    with temp_file.open("w", encoding="utf-8") as file:
        json.dump({"files": checkpoints}, file)
        file.flush()
        os.fsync(file.fileno())

    os.replace(temp_file, CHECKPOINT_FILE)


def process_record(raw_line, output, seen_ids):
    try:
        event = parse_json_line(raw_line.decode("utf-8"))

        if event is None:
            return

        event_id = event.get("event_id")

        if event_id and event_id in seen_ids:
            return

        event = classify_event(event)

        output.write(json.dumps(event, ensure_ascii=False) + "\n")
        output.flush()
        os.fsync(output.fileno())

        if event_id:
            seen_ids.add(event_id)

        logger.info(
            "Event=%s | Type=%s | HTTP=%s | Priority=%s",
            event_id,
            event["classification"]["category"],
            event["response"]["http_status"],
            event["classification"]["priority"],
        )

    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
        logger.exception("Failed to process audit record")


def discover_audit_files():
    rotated = []
    pattern = re.compile(re.escape(AUDIT_FILE.name) + r"\.(\d+)$")

    for path in AUDIT_FILE.parent.glob(AUDIT_FILE.name + ".*"):
        match = pattern.match(path.name)

        if match and path.is_file():
            rotated.append((int(match.group(1)), path))

    rotated.sort(key=lambda item: item[0], reverse=True)

    files = [path for _, path in rotated]

    if AUDIT_FILE.exists():
        files.append(AUDIT_FILE)

    return files


def run_daemon():
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    seen_ids = load_seen_ids()
    checkpoints = load_checkpoint()
    announced_inodes = set()

    logger.info("Starting rotation-aware WAF log daemon")
    logger.info("Audit input: %s", AUDIT_FILE)
    logger.info("Event output: %s", OUTPUT_FILE)
    logger.info("Checkpoint: %s", CHECKPOINT_FILE)

    while True:
        try:
            for path in discover_audit_files():
                with path.open("rb") as audit:
                    stat = os.fstat(audit.fileno())
                    inode = str(stat.st_ino)
                    offset = checkpoints.get(inode, 0)

                    if stat.st_size < offset:
                        logger.warning(
                            "File truncated: %s; resetting offset", path
                        )
                        offset = 0

                    if inode not in announced_inodes:
                        if inode not in checkpoints:
                            logger.info(
                                "New audit file detected: %s | inode=%s",
                                path, inode
                            )
                        announced_inodes.add(inode)

                    audit.seek(offset)

                    with OUTPUT_FILE.open("a", encoding="utf-8") as output:
                        while True:
                            start_offset = audit.tell()
                            raw_line = audit.readline()

                            if not raw_line:
                                break

                            if not raw_line.endswith(b"\n"):
                                audit.seek(start_offset)
                                break

                            process_record(raw_line, output, seen_ids)

                            checkpoints[inode] = audit.tell()
                            save_checkpoint(checkpoints)

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            raise
        except Exception:
            logger.exception("Unexpected daemon error")
            time.sleep(5)


if __name__ == "__main__":
    try:
        run_daemon()
    except KeyboardInterrupt:
        logger.info("Daemon stopped")
        sys.exit(0)
