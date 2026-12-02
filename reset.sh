#!/usr/bin/env bash

set -Eeuo pipefail

cd "$(dirname "$0")"

echo "======================================"
echo " RESET AI DEFENSE FRAMEWORK"
echo "======================================"

echo "This will clear logs, analysis data,"
echo "candidate rules and AI-generated rules."

read -rp "Type RESET to continue: " CONFIRM

if [ "$CONFIRM" != "RESET" ]; then
    echo "Reset cancelled."
    exit 0
fi

# ==========================================
# STOP EVENT PRODUCERS
# ==========================================

echo "[1/7] Stopping attack and event delivery"

docker compose --profile analysis stop \
    attacker-bot event-worker detector

echo "Check n8n and ensure no execution or"
echo "rule deployment is still running."

read -rp "Type YES after all executions finish: " READY

if [ "$READY" != "YES" ]; then
    echo "Reset cancelled. Workers remain stopped."
    exit 1
fi

docker compose stop -t 120 \
    n8n rule-deployer waf waf-dashboard dashboard

# ==========================================
# BACKUP AND RESET AI RULES
# ==========================================

echo "[2/7] Resetting AI-generated rules"

sudo mkdir -p defense/output/backups

sudo cp waf/rules/zzz-ai-rules.conf \
    "defense/output/backups/rules-before-reset-$(date +%Y%m%d-%H%M%S).conf"

sudo truncate -s 0 waf/rules/zzz-ai-rules.conf

# ==========================================
# RESET WAF LOGS
# ==========================================

echo "[3/7] Resetting WAF logs"

sudo find waf-logs \
    -type f -name "*.log" \
    -exec truncate -s 0 {} +

# ==========================================
# RESET DETECTOR
# ==========================================

echo "[4/7] Resetting detector output"

sudo find detector/output \
    -type f -name "*.jsonl" \
    -exec truncate -s 0 {} +

sudo rm -f detector/output/checkpoint.json

# ==========================================
# RESET ANALYSIS DATABASES
# ==========================================

echo "[5/7] Resetting analysis databases"

for DIR in detector/output defense/output; do
    for DB in ai-analysis.db analysis.db; do
        sudo rm -f \
            "$DIR/$DB" \
            "$DIR/$DB-wal" \
            "$DIR/$DB-shm" \
            "$DIR/$DB-journal"
    done
done

# ==========================================
# RESET RULE DEPLOYMENT DATA
# ==========================================

echo "[6/7] Resetting rule deployment data"

for DIR in candidates approved rejected; do
    sudo find "defense/output/$DIR" \
        -maxdepth 1 -type f -name "*.json" \
        -delete
done

sudo find defense/control \
    -maxdepth 1 -type f \
    \( -name "*.request.json" \
    -o -name "*.response.json" \) \
    -delete

# ==========================================
# RESET ATTACKER DATA
# ==========================================

echo "[7/7] Resetting attacker data"

docker compose run --rm --no-deps \
    --entrypoint sh attacker-bot -c '
    set -e

    for FILE in \
        attack_results.jsonl \
        unblocked_payloads.jsonl \
        agent_memory.jsonl \
        waf_events.jsonl \
        waf_analysis.jsonl
    do
        if [ -f "/data/$FILE" ]; then
            truncate -s 0 "/data/$FILE"
        fi
    done
'

echo "======================================"
echo " RESET COMPLETED"
echo " Run bash deploy.sh to start again."
echo "======================================"
