#!/usr/bin/env bash

set -Eeuo pipefail

cd "$(dirname "$0")/.."

echo "======================================"
echo " VERIFYING AI DEFENSE FRAMEWORK"
echo "======================================"

# ==========================================
# WAF HEALTH CHECK
# ==========================================

echo "[1/7] Checking WAF availability"

for i in $(seq 1 60); do
    if curl -kfsS --max-time 5 \
        https://localhost:8443/ \
        -o /dev/null 2>/dev/null; then
        break
    fi

    sleep 2
done

curl -kfsS --max-time 5 \
    https://localhost:8443/ \
    -o /dev/null

echo "WAF health check: OK"

# ==========================================
# NGINX CONFIGURATION
# ==========================================

echo "[2/7] Checking WAF configuration"

docker compose exec -T waf nginx -t

# ==========================================
# OLLAMA MODEL
# ==========================================

echo "[3/7] Checking Ollama models"

for MODEL in qwen3:4b; do
    docker compose exec -T ollama \
        ollama show "$MODEL" >/dev/null

    echo "$MODEL: OK"
done

# ==========================================
# DIRECTORY PERMISSIONS
# ==========================================

echo "[4/7] Checking directory permissions"

docker compose exec -T waf sh -ec '
    test -r /etc/nginx/certs/lab.test-key.pem
    test -w /var/log/modsecurity
    test -w /control
'

docker compose exec -T n8n sh -ec '
    test -w /home/node/.n8n-files/candidates
'

docker compose exec -T rule-deployer sh -ec '
    test -w /control
    test -w /app/waf/rules/zzz-ai-rules.conf
    test -r /app/defense/output/candidates
    test -w /app/defense/output/backups
'

echo "Directory permissions: OK"

# ==========================================
# N8N READINESS
# ==========================================

echo "[5/7] Checking n8n readiness"

docker compose exec -T n8n node -e '
    fetch("http://127.0.0.1:5678/healthz/readiness", {
        signal: AbortSignal.timeout(10000)
    })
    .then(r => {
        if (!r.ok) throw new Error("n8n not ready");
        console.log("n8n readiness: OK");
    })
    .catch(e => {
        console.error(e.message);
        process.exit(1);
    });
'

# ==========================================
# WEBHOOK AND DEPLOYMENT API
# ==========================================

echo "[6/7] Checking webhook authentication"
echo "[7/7] Checking deployment API"

docker compose --profile analysis config --format json |
python3 -c '
import json
import sys

services = json.load(sys.stdin)["services"]

print(json.dumps({
    "webhook_url": services["event-worker"]["environment"]["N8N_WEBHOOK_URL"],
    "webhook_token": services["event-worker"]["environment"]["N8N_WEBHOOK_TOKEN"],
    "deployment_token": services["rule-deployer"]["environment"]["DEPLOYMENT_TOKEN"]
}))
' | docker compose exec -T n8n node -e '
const fs = require("fs");

const config = JSON.parse(
    fs.readFileSync(0, "utf8")
);

async function post(url, headers, body) {
    return fetch(url, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            ...headers
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(30000)
    });
}

async function main() {

    const eventId = "deploy-healthcheck-" + Date.now();

    const event = {
        event_id: eventId,
        traffic_type: "healthcheck",
        evidence_truncated: false,

        classification: {
            category: "healthcheck"
        },

        request: {
            method: "GET",
            uri: "/healthz",
            headers: {},
            body: null
        },

        detection: {
            is_interrupted: false,
            triggered_rules: [],
            messages: [],
            rule_evidence: []
        }
    };

    // Check webhook without authentication.
    const unauthorized = await post(
        config.webhook_url, {}, event
    );

    if (![401, 403].includes(unauthorized.status)) {
        throw new Error(
            "Unexpected unauthenticated webhook status: "
            + unauthorized.status
        );
    }

    console.log("Webhook access protection: OK");

    // Check webhook with valid authentication.
    const webhook = await post(
        config.webhook_url,
        {"X-Webhook-Token": config.webhook_token},
        event
    );

    if (!webhook.ok) {
        throw new Error(
            "Webhook failed: HTTP " + webhook.status
        );
    }

    const result = await webhook.json();

    if (
        result.event_id !== eventId ||
        result.accepted !== true ||
        result.analysis_route !== "SKIPPED" ||
        result.analysis?.action !== "NO_RULE" ||
        result.deployment_status !== "NOT_DEPLOYED"
    ) {
        throw new Error("Unexpected workflow response");
    }

    console.log("Webhook authentication: OK");
    console.log("Workflow execution: OK");

    // Check deployment API without token.
    const deployURL = "http://rule-deployer:8090/deploy";

    let denied;

    for (let i = 0; i < 30; i++) {
        try {
            denied = await post(deployURL, {}, {});
            break;
        } catch (err) {
            if (i === 29) throw err;
            await new Promise(r => setTimeout(r, 2000));
        }
    }

    if (denied.status !== 401) {
        throw new Error(
            "Deployment API access protection failed"
        );
    }

    console.log("Deployment API access protection: OK");

    // Authenticated request with invalid body.
    // No rule will be deployed.
    const deployment = await post(
        deployURL,
        {"X-Deployment-Token": config.deployment_token},
        {}
    );

    const response = await deployment.json();

    if (
        deployment.status !== 400 ||
        response.status !== "BAD_REQUEST"
    ) {
        throw new Error(
            "Deployment API validation failed"
        );
    }

    console.log("Deployment token: OK");
    console.log("Deployment API validation: OK");
}

main().catch(error => {
    console.error(error.message);
    process.exit(1);
});
'

echo "======================================"
echo " ALL DEPLOYMENT CHECKS PASSED"
echo "======================================"
