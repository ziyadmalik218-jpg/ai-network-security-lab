#!/usr/bin/env bash

set -Eeuo pipefail

cd "$(dirname "$0")"

trap 'echo "Deployment failed at line $LINENO" >&2' ERR

echo "======================================"
echo " AI NETWORK DEFENSE FRAMEWORK"
echo "======================================"

# Check prerequisites

for CMD in docker python3 openssl sudo curl; do
    command -v "$CMD" >/dev/null || {
        echo "Missing dependency: $CMD"
        exit 1
    }
done

docker compose version >/dev/null
docker info >/dev/null

# Initialize environment

echo "[1/11] Preparing environment"
bash scripts/init-env.sh

# Prepare directories

echo "[2/11] Preparing directories"
bash scripts/init-directories.sh

# Generate TLS certificates

echo "[3/11] Preparing TLS"
bash scripts/init-tls.sh

# Configure permissions

echo "[4/11] Initializing permissions"
bash scripts/init-permissions.sh

# Validate Docker Compose

echo "[5/11] Validating Docker Compose"
docker compose --profile analysis config --quiet

# Pause existing event delivery during deployment

docker compose --profile analysis stop event-worker

# Start infrastructure

echo "[6/11] Starting infrastructure"

docker compose up -d --build \
    postgres redis sqli ollama n8n

# Initialize LLM

echo "[7/11] Initializing Ollama"

bash scripts/init-ollama.sh

# Initialize n8n

echo "[8/11] Initializing n8n"

bash scripts/init-n8n.sh

# Start remaining framework services

echo "[9/11] Starting framework"

docker compose up -d --build \
    waf \
    detector \
    rule-deployer \
    attacker-bot \
    dashboard \
    waf-dashboard

# Verify all components

echo "[10/11] Verifying deployment"

bash scripts/verify-deployment.sh

# Start event delivery after verification

echo "[11/11] Starting event worker"

docker compose --profile analysis up \
    -d --build event-worker

docker compose --profile analysis ps

echo "======================================"
echo " AI DEFENSE FRAMEWORK READY"
echo "======================================"

echo "Web Application : https://IP-VM:8443"
echo "Attack Dashboard: http://IP-VM:8050"
echo "WAF Dashboard   : http://IP-VM:8060"
echo "n8n Dashboard   : http://IP-VM:5678"
echo "LLM Model       : qwen3:4b"
echo "======================================"
