#!/usr/bin/env bash

set -euo pipefail

CERT=nginx/certs/lab.test.pem
KEY=nginx/certs/lab.test-key.pem

if [ -f "$CERT" ] && [ -f "$KEY" ]; then
    echo "TLS certificate already exists"
    exit 0
fi

if [ -e "$CERT" ] || [ -e "$KEY" ]; then
    echo "Incomplete TLS certificate pair" >&2
    exit 1
fi

mkdir -p nginx/certs

umask 077

openssl req -x509 \
    -nodes \
    -days 365 \
    -newkey rsa:2048 \
    -keyout "$KEY" \
    -out "$CERT" \
    -subj "/CN=lab.test" \
    -addext "subjectAltName=DNS:lab.test,DNS:waf,DNS:localhost,IP:127.0.0.1"

chmod 644 "$CERT"
chmod 600 "$KEY"

echo "TLS certificate generated"
