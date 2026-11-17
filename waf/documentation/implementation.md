# WAF Implementation Documentation

## 1. Implementation Overview

The Web Application Firewall (WAF) is implemented using ModSecurity v3 integrated with the OWASP Core Rule Set (CRS) 3.3.10.

The deployment uses Docker Compose and an Nginx reverse proxy. Nginx terminates incoming HTTPS connections and forwards HTTP requests to the WAF service for inspection before reaching the DVPWA backend application.

The WAF implementation is configured in `docker-compose.yml`, while reverse proxy and TLS settings are maintained in `nginx/nginx.conf`.

## 2. Technology and Version

| Component | Configuration |
|---|---|
| WAF Engine | ModSecurity v3 |
| WAF Image | `owasp/modsecurity-crs:3.3.10-nginx-202608131208` |
| OWASP CRS | 3.3.10 |
| Reverse Proxy | Nginx Stable Alpine |
| Backend | DVPWA (`sqli`) |
| Deployment | Docker Compose |

## 3. ModSecurity Configuration

The WAF service is defined in `docker-compose.yml`.

### 3.1 Backend and Listener

| Parameter | Value | Description |
|---|---|---|
| `BACKEND` | `http://sqli:8080` | Backend application address |
| `PORT` | `8080` | WAF HTTP listener |
| `SERVER_NAME` | `waf` | WAF server name |
| `BLOCKING_PARANOIA` | `1` | OWASP CRS paranoia level |

### 3.2 Rule Engine

The implementation uses:

```yaml
MODSEC_RULE_ENGINE: "On"
```

This enables active request blocking when ModSecurity determines that a request violates the configured security rules and blocking criteria.

Two operating modes were used during validation:

- **DetectionOnly:** Requests are inspected and logged without being blocked.
- **On (Blocking Mode):** Requests that meet the blocking criteria are rejected.

The current deployment uses Blocking Mode.

### 3.3 Anomaly Score Configuration

The configured OWASP CRS parameters are:

| Parameter | Value |
|---|---:|
| Inbound anomaly score threshold | 5 |
| Paranoia level | 1 |

The WAF evaluates applicable rule matches and their anomaly scores. A request reaching the configured inbound threshold is blocked in Blocking Mode.

## 4. Audit Logging Configuration

The WAF audit logging configuration is:

```yaml
MODSEC_AUDIT_ENGINE: "On"
MODSEC_AUDIT_LOG: "/dev/stdout"
MODSEC_AUDIT_LOG_FORMAT: "JSON"
MODSEC_AUDIT_LOG_TYPE: "Serial"
ACCESSLOG: "/dev/stdout"
ERRORLOG: "/dev/stderr"
```

The configuration provides:

- Audit logging enabled.
- JSON-formatted audit records.
- Serial audit log format.
- Audit output directed to container standard output.
- Access and error logs directed to standard output and standard error.

Logs can be retrieved using Docker Compose:

```bash
docker compose logs waf
```

The JSON audit output can serve as a potential input for downstream security analysis and future LLM integration.

Raw audit logs should be reviewed and sanitized before being shared or committed to a repository.

## 5. Nginx Reverse Proxy Configuration

Nginx is configured in `nginx/nginx.conf`.

### 5.1 WAF Upstream

```nginx
upstream waf_backend {
    server waf:8080;
}
```

The upstream directs application traffic to the WAF service through the Docker network.

### 5.2 HTTP to HTTPS Redirection

```nginx
server {
    listen 80;
    server_name lab.test;

    return 301 https://$host:8443$request_uri;
}
```

HTTP requests are redirected to the HTTPS endpoint exposed on host port 8443.

### 5.3 TLS Termination

```nginx
server {
    listen 443 ssl;
    server_name lab.test;

    ssl_certificate /etc/nginx/certs/lab.test.pem;
    ssl_certificate_key /etc/nginx/certs/lab.test-key.pem;

    ssl_protocols TLSv1.2 TLSv1.3;
}
```

TLS termination takes place at Nginx. The subsequent connection from Nginx to the WAF uses HTTP within the Docker network.

### 5.4 Reverse Proxy and Forwarded Headers

```nginx
location / {
    proxy_pass http://waf_backend;

    proxy_http_version 1.1;

    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $http_host;
    proxy_set_header X-Forwarded-Port 8443;
}
```

These headers provide request and connection context to downstream services.

## 6. Docker Network Integration

The WAF participates in two Docker networks:

- `nginx_waf_network`: Communication between Nginx and WAF.
- `waf_app_network`: Communication between WAF and DVPWA.

The backend application also connects to `backend_network`, which is configured as an internal Docker network.

This network arrangement separates frontend proxy communication, WAF inspection, and backend application connectivity.

## 7. Deployment Procedure

The core services are started independently of the LLM and attacker-bot components.

Start backend dependencies and application:

```bash
docker compose up -d postgres redis sqli
```

Start the WAF:

```bash
docker compose up -d waf
```

Start Nginx:

```bash
docker compose up -d nginx
```

Verify service status:

```bash
docker compose ps
```

Verify the WAF rule engine:

```bash
docker compose exec waf printenv MODSEC_RULE_ENGINE
```

Expected current value:

```text
On
```

## 8. Functional Verification

Verify internal Nginx-to-WAF connectivity:

```bash
docker compose exec nginx wget -S -O- http://waf:8080/
```

Verify HTTPS access through Nginx:

```bash
curl -k --resolve lab.test:8443:127.0.0.1 \
  https://lab.test:8443/
```

A successful normal application response indicates that the reverse proxy, WAF, and backend application are communicating.

## 9. Implementation Scope

This implementation covers:

- ModSecurity deployment with OWASP CRS.
- Nginx TLS termination and reverse proxy integration.
- Docker network segmentation.
- Blocking Mode configuration.
- JSON audit logging.
- Initial validation against common web application attack scenarios.

Custom ModSecurity rules and LLM-based log analysis are not part of the current implementation scope.
