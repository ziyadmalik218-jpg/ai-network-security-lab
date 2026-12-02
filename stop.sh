#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")"

docker compose --profile analysis stop

echo "AI Network Defense stopped"
