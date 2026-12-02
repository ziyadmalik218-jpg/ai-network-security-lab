#!/usr/bin/env bash

set -Eeuo pipefail

cd "$(dirname "$0")/.."

WORKFLOW_FILE="n8n/workflows/realtime.json"

echo "Initializing n8n..."

# ==========================================
# VALIDATE WORKFLOW
# ==========================================

python3 scripts/credential-json.py --check

WORKFLOW_ID=$(python3 - <<'PY'
import json

with open("n8n/workflows/realtime.json") as f:
    data = json.load(f)

workflow = data[0] if isinstance(data, list) else data
print(workflow["id"])
PY
)

# ==========================================
# WAIT FOR N8N
# ==========================================

wait_n8n() {
    for i in $(seq 1 60); do

        if docker compose exec -T n8n node -e '
            fetch("http://127.0.0.1:5678/healthz/readiness")
                .then(r => process.exit(r.ok ? 0 : 1))
                .catch(() => process.exit(1))
        ' >/dev/null 2>&1; then

            echo "n8n is ready"
            return 0
        fi

        sleep 2
    done

    echo "n8n readiness check failed" >&2
    return 1
}

wait_n8n

# ==========================================
# CHECK EXISTING WORKFLOW
# ==========================================

EXISTING_WORKFLOWS=$(
    docker compose exec -T n8n \
        n8n list:workflow --onlyId
)

if printf '%s\n' "$EXISTING_WORKFLOWS" |
    grep -Fxq "$WORKFLOW_ID"; then

    echo "Workflow already exists: $WORKFLOW_ID"
    echo "Skipping credential and workflow import."
    echo "Existing configuration preserved."

    exit 0
fi

if [ -n "$(printf '%s' "$EXISTING_WORKFLOWS" | tr -d '[:space:]')" ]; then
    echo "Other workflows detected."
    echo "Provisioning stopped to protect existing data."
    exit 1
fi

# ==========================================
# FIRST INSTALLATION
# ==========================================

echo "New n8n installation detected."
echo "Open n8n at http://IP-VM:5678"
echo "Complete the owner account setup."
echo "Continue only on a fresh instance without credentials."

read -rp "Owner setup completed? [yes/no]: " CONFIRM

if [ "$CONFIRM" != "yes" ]; then
    echo "Provisioning cancelled."
    exit 1
fi

# ==========================================
# TEMPORARY DIRECTORY
# ==========================================

TEMP_DIR=$(
    docker compose exec -T n8n \
        mktemp -d /tmp/ai-defense.XXXXXX
)

cleanup() {
    docker compose exec -T n8n \
        rm -rf -- "$TEMP_DIR" >/dev/null 2>&1 || true
}

trap cleanup EXIT

# ==========================================
# GENERATE CREDENTIALS
# ==========================================

echo "Generating deployment credentials..."

docker compose --profile analysis config --format json |
python3 -c '
import json
import os
import subprocess
import sys

config = json.load(sys.stdin)["services"]

env = os.environ.copy()

env["N8N_WEBHOOK_TOKEN"] = config[
    "event-worker"
]["environment"]["N8N_WEBHOOK_TOKEN"]

env["DEPLOYMENT_TOKEN"] = config[
    "rule-deployer"
]["environment"]["DEPLOYMENT_TOKEN"]

subprocess.run(
    [sys.executable, "scripts/credential-json.py"],
    env=env,
    check=True
)
' | docker compose exec -T n8n sh -c '
    umask 077
    cat > "$1/credentials.json"
' sh "$TEMP_DIR"

# ==========================================
# IMPORT CREDENTIALS
# ==========================================

echo "Importing credentials..."

docker compose exec -T n8n \
    n8n import:credentials \
    --input="$TEMP_DIR/credentials.json"

docker compose exec -T n8n \
    rm -f "$TEMP_DIR/credentials.json"

# ==========================================
# IMPORT WORKFLOW
# ==========================================

echo "Importing workflow..."

docker compose exec -T n8n sh -c '
    umask 077
    cat > "$1/realtime.json"
' sh "$TEMP_DIR" < "$WORKFLOW_FILE"

docker compose exec -T n8n \
    n8n import:workflow \
    --input="$TEMP_DIR/realtime.json"

# ==========================================
# PUBLISH WORKFLOW
# ==========================================

echo "Publishing workflow..."

docker compose exec -T n8n \
    n8n publish:workflow \
    --id="$WORKFLOW_ID"

cleanup
trap - EXIT

# ==========================================
# RESTART N8N
# ==========================================

docker compose restart n8n

wait_n8n

echo "======================================"
echo " n8n provisioning completed"
echo " Workflow ID: $WORKFLOW_ID"
echo "======================================"
