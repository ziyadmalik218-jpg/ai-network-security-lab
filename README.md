# AI-Enhanced Automated Network Defense

Security laboratory for developing an automated
network defense system using WAF and Local LLM.

## Project Objectives

- Build a vulnerable web application
- Implement an HTTPS reverse proxy
- Integrate a Web Application Firewall
- Analyze security logs using a local LLM
- Develop an automated defense feedback loop

## Technology Stack

- Ubuntu Server 24.04 LTS
- Docker Engine
- Docker Compose
- Python FastAPI
- Nginx
- mkcert

## Week 1 Architecture

Client
  |
  | HTTPS
  v
Nginx Reverse Proxy
  |
  | HTTP (Docker Internal Network)
  v
FastAPI Web Application

## Requirements

- Ubuntu Server 24.04
- Docker Engine
- Docker Compose
- mkcert

## Initial Setup

1. Clone repository.
2. Install Docker and mkcert.
3. Generate local TLS certificates.
4. Trust the local development CA.
5. Start Docker Compose.

## Generate Certificates

Run from the project root:

```bash
mkcert -install

mkcert \
  -cert-file nginx/certs/lab.test.pem \
  -key-file nginx/certs/lab.test-key.pem \
  lab.test localhost 127.0.0.1
```

## Start Services

```bash
docker compose up -d --build
```

## Access Application

https://lab.test:8443

Configure local name resolution and
certificate trust before accessing the lab.

## Verify Services

```bash
docker compose ps

docker compose exec nginx nginx -t

curl https://localhost:8443/health
```

## Security Warning

This project contains intentionally vulnerable
components for educational purposes.

Deploy only in an isolated laboratory environment.

Do not expose this application to the public internet.
