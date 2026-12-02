#!/usr/bin/env bash

set -euo pipefail

mkdir -p waf-logs
mkdir -p waf/rules
mkdir -p detector/output
mkdir -p defense/control
mkdir -p defense/output/candidates
mkdir -p defense/output/approved
mkdir -p defense/output/rejected
mkdir -p defense/output/backups
mkdir -p nginx/certs
mkdir -p n8n/workflows
mkdir -p .deploy-state

if [ ! -f waf/rules/zzz-ai-rules.conf ]; then
    touch waf/rules/zzz-ai-rules.conf
fi

echo "Directories ready"
