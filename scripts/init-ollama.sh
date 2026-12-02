#!/usr/bin/env bash

set -euo pipefail

for i in $(seq 1 60); do
    if docker compose exec -T ollama \
        ollama list >/dev/null 2>&1; then
        break
    fi

    sleep 2
done

docker compose exec -T ollama ollama list >/dev/null

for MODEL in qwen3:4b; do

    if docker compose exec -T ollama \
        ollama show "$MODEL" >/dev/null 2>&1
    then
        echo "$MODEL already available"
    else
        docker compose exec -T ollama \
            ollama pull "$MODEL"
    fi

done
