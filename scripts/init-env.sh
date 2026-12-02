#!/usr/bin/env bash

set -euo pipefail

if [ ! -f .env ]; then
    umask 077
    cp .env.example .env
fi

python3 - <<'PY'
from pathlib import Path
import secrets

p = Path(".env")
lines = p.read_text().splitlines()

keys = [
    "N8N_ENCRYPTION_KEY",
    "N8N_WEBHOOK_TOKEN",
    "DEPLOYMENT_TOKEN"
]

for key in keys:
    indexes = [
        i for i, line in enumerate(lines)
        if line.startswith(key + "=")
    ]

    if len(indexes) > 1:
        raise SystemExit(f"Duplicate variable: {key}")

    if not indexes:
        lines.append(
            f"{key}={secrets.token_hex(32)}"
        )
    elif not lines[indexes[0]].split("=", 1)[1].strip():
        lines[indexes[0]] = (
            f"{key}={secrets.token_hex(32)}"
        )

p.write_text("\n".join(lines) + "\n")
p.chmod(0o600)

print("Environment ready")
PY
