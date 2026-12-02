#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

HOST_UID=$(id -u)
HOST_GID=$(id -g)

WAF_GID=101

N8N_UID=1000
N8N_GID=1000

echo "Initializing directory permissions..."

# ==========================================
# TLS CERTIFICATES
# ==========================================

sudo chown "$HOST_UID:$WAF_GID" nginx/certs
sudo chmod 750 nginx/certs

sudo chown "$HOST_UID:$WAF_GID" \
    nginx/certs/lab.test.pem \
    nginx/certs/lab.test-key.pem

sudo chmod 644 nginx/certs/lab.test.pem
sudo chmod 640 nginx/certs/lab.test-key.pem

# ==========================================
# WAF LOGS
# ==========================================

sudo chown "$HOST_UID:$WAF_GID" waf-logs
sudo chmod 2775 waf-logs

# ==========================================
# WAF CONTROL DIRECTORY
# ==========================================

sudo chown "$HOST_UID:$WAF_GID" defense/control
sudo chmod 2770 defense/control

# ==========================================
# DETECTOR AND ANALYSIS OUTPUT
# ==========================================

sudo chown "$HOST_UID:$HOST_GID" \
    detector/output \
    defense/output

sudo chmod 775 \
    detector/output \
    defense/output

# ==========================================
# N8N CANDIDATE RULE DIRECTORY
# ==========================================

sudo chown "$N8N_UID:$N8N_GID" \
    defense/output/candidates

sudo chmod 2770 \
    defense/output/candidates

# ==========================================
# DEPLOYMENT OUTPUT
# ==========================================

sudo chown "$HOST_UID:$HOST_GID" \
    defense/output/approved \
    defense/output/rejected \
    defense/output/backups

sudo chmod 750 \
    defense/output/approved \
    defense/output/rejected \
    defense/output/backups

# ==========================================
# AI CUSTOM RULES
# ==========================================

sudo chown "$HOST_UID:$WAF_GID" waf/rules
sudo chmod 755 waf/rules

sudo chown "$HOST_UID:$WAF_GID" \
    waf/rules/zzz-ai-rules.conf

sudo chmod 640 waf/rules/zzz-ai-rules.conf

echo "Permissions successfully initialized."
