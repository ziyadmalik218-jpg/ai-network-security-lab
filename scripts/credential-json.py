#!/usr/bin/env python3

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

data = json.loads(
    (ROOT / "n8n/workflows/realtime.json").read_text()
)

workflow = data[0] if isinstance(data, list) else data

mapping = {
    "WAF Event": {
        "header": "X-Webhook-Token",
        "env": "N8N_WEBHOOK_TOKEN"
    },
    "HTTP Request": {
        "header": "X-Deployment-Token",
        "env": "DEPLOYMENT_TOKEN"
    }
}

credentials = []

check_only = "--check" in sys.argv

for node_name, config in mapping.items():

    node = next(
        (n for n in workflow["nodes"]
         if n["name"] == node_name),
        None
    )

    if node is None:
        raise SystemExit(f"Node not found: {node_name}")

    ref = node.get("credentials", {}).get(
        "httpHeaderAuth"
    )

    if not ref or not ref.get("id") or not ref.get("name"):
        raise SystemExit(
            f"Missing credential reference: {node_name}"
        )

    if check_only:
        print(f"Node: {node_name}")
        print(f"Credential: {ref['name']}")
        print(f"ID: {ref['id']}")
        print(f"Header: {config['header']}")
        print(f"Token source: {config['env']}")
        print()
        continue

    token = os.environ.get(config["env"], "").strip()

    if not token:
        raise SystemExit(
            f"Missing token: {config['env']}"
        )

    credentials.append({
        "id": ref["id"],
        "name": ref["name"],
        "type": "httpHeaderAuth",
        "data": {
            "name": config["header"],
            "value": token
        }
    })

if check_only:
    print("Credential references: OK")
else:
    print(json.dumps(credentials, indent=2))
