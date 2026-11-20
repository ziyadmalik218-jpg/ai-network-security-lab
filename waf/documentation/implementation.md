# WAF Implementation

## 1. Implementation Overview

The Web Application Firewall (WAF) is implemented using the OWASP ModSecurity CRS Nginx container.

The implementation integrates Nginx, ModSecurity v3, and OWASP Core Rule Set (CRS) 3.3.10 within a single Docker container.

Nginx handles incoming HTTP and HTTPS connections, TLS termination, and reverse proxy functionality. ModSecurity inspects incoming requests using OWASP CRS rules before forwarding permitted traffic to the DVPWA backend.

The WAF is deployed using Docker Compose and communicates with the backend application through a dedicated Docker network.

The current configuration operates in Blocking Mode.

## 2. Technology and Version

The implementation uses the following components:

| Component | Technology / Version |
|---|---|
| WAF Container Image | `owasp/modsecurity-crs:3.3.10-nginx-202608131208` |
| Web Server | Nginx 1.30.4 |
| ModSecurity Connector | 1.0.4 |
| ModSecurity Engine | v3.0.16 |
| OWASP CRS | 3.3.10 |
| Backend Application | DVPWA |
| Backend Runtime | Python |
| Container Orchestration | Docker Compose |
| Audit Logging | JSON via Docker stdout |

Nginx and ModSecurity operate within the same WAF container. A separate Nginx reverse proxy container is not required.

## 3. ModSecurity Configuration

ModSecurity is enabled through the WAF container environment variables defined in `docker-compose.yml`.

### 3.1 Backend and Listener

The backend and listener configuration uses the following environment variables:

| Variable | Value | Description |
|---|---|---|
| `BACKEND` | `http://sqli:8080` | Backend application address |
| `PORT` | `8080` | HTTP listener port |
| `SERVER_NAME` | `lab.test` | Configured server name |
| `SSL_PORT` | `8443` | HTTPS listener port |

The WAF forwards permitted requests to the DVPWA service using the Docker Compose service name `sqli`.

### 3.2 Rule Engine

The ModSecurity rule engine is configured using:

| Variable | Value | Description |
|---|---|---|
| `MODSEC_RULE_ENGINE` | `On` | Enables request blocking |
| `BLOCKING_PARANOIA` | `1` | OWASP CRS paranoia level |

The current deployment uses Blocking Mode.

During initial validation, DetectionOnly Mode was also used to evaluate rule detection without actively blocking incoming requests.

The rule engine can be configured through the `MODSEC_RULE_ENGINE` environment variable:

- `DetectionOnly`: Inspects requests and generates security events without enforcing ModSecurity blocking.
- `On`: Enables request inspection and blocking based on configured rules and anomaly score thresholds.

### 3.3 Anomaly Score Configuration

The implementation uses OWASP CRS anomaly scoring to evaluate detected request patterns.

The configured inbound anomaly score threshold is 5.

Requests reaching or exceeding the configured threshold are subject to blocking decisions when the rule engine operates in Blocking Mode.

The configured paranoia level is 1, providing the baseline detection configuration for the laboratory implementation.

## 4. Audit Logging Configuration

ModSecurity audit logging is enabled through the following environment variables:

| Variable | Value | Description |
|---|---|---|
| `MODSEC_AUDIT_ENGINE` | `On` | Enables audit logging |
| `MODSEC_AUDIT_LOG` | `/dev/stdout` | Audit log destination |
| `MODSEC_AUDIT_LOG_FORMAT` | `JSON` | Structured JSON output |
| `MODSEC_AUDIT_LOG_TYPE` | `Serial` | Serial audit log format |
| `ACCESSLOG` | `/dev/stdout` | Nginx access log destination |
| `ERRORLOG` | `/dev/stderr` | Nginx error log destination |

Audit events are written to Docker standard output and can be retrieved using Docker container logs.

The structured JSON audit events provide information such as:

- Transaction identifiers.
- Triggered rule IDs.
- Anomaly scores.
- HTTP response status.
- Request interruption status.
- Blocking-related information.

These events can be used for downstream security monitoring and integration with the Python Daemon Log Analyzer.

## 5. Nginx Reverse Proxy Configuration

Nginx is integrated into the WAF container and configured to handle incoming HTTP and HTTPS traffic.

The custom Nginx configuration template is maintained at:

`nginx/templates/conf.d/default.conf.template`

The template is mounted into the WAF container through Docker Compose.

### 5.1 WAF Upstream

The WAF uses the configured backend address:

`http://sqli:8080`

The `sqli` hostname refers to the DVPWA service within the Docker Compose network.

Permitted requests are forwarded to the backend application through the dedicated `waf_app_network`.

### 5.2 HTTP to HTTPS Redirection

HTTP-to-HTTPS redirection is enabled through the following environment variables:

| Variable | Value |
|---|---|
| `NGINX_ALWAYS_TLS_REDIRECT` | `on` |
| `NGINX_PORT_IN_REDIRECT` | `on` |

HTTP requests received through port 8080 are redirected to HTTPS.

The HTTPS endpoint is exposed through host port 8443.

### 5.3 TLS Termination

TLS termination is handled by Nginx within the WAF container.

The certificate configuration uses:

| Variable | Value |
|---|---|
| `SSL_PORT` | `8443` |
| `SSL_CERT_FILE` | `/etc/nginx/certs/lab.test.pem` |
| `SSL_CERT_KEY_FILE` | `/etc/nginx/certs/lab.test-key.pem` |
| `SSL_OCSP_STAPLING` | `off` |

The certificate directory is mounted from the local repository:

`./nginx/certs:/etc/nginx/certs:ro`

The certificates are local laboratory certificates and are not committed to the repository.

Each team member must generate or provide their own local certificates before starting the WAF service.

### 5.4 Reverse Proxy and Forwarded Headers

Nginx operates as the reverse proxy between clients and the DVPWA backend.

The request processing sequence is:

1. Nginx receives the incoming connection.
2. HTTPS connections undergo TLS termination.
3. ModSecurity inspects the request using OWASP CRS.
4. Requests permitted by the WAF are forwarded to the DVPWA backend.
5. The backend response is returned through Nginx to the client.

The custom Nginx configuration template defines the reverse proxy behavior and backend forwarding configuration.

## 6. Docker Network Integration

The WAF is connected to two Docker networks:

| Network | Connected Services | Purpose |
|---|---|---|
| `frontend_network` | WAF, Ollama, Attacker Bot | Frontend component communication |
| `waf_app_network` | WAF, DVPWA | WAF-to-application communication |
| `backend_network` | DVPWA, PostgreSQL, Redis | Internal application and backend communication |

The `backend_network` is configured with `internal: true`.

This network configuration separates backend services from direct frontend connectivity.

The WAF communicates with DVPWA through `waf_app_network`, while DVPWA communicates with PostgreSQL and Redis through `backend_network`.

## 7. Deployment Procedure

The WAF deployment uses Docker Compose.

Before starting the deployment, ensure that:

- Docker and Docker Compose are installed.
- The repository has been cloned.
- Local TLS certificate and private key files are available in `nginx/certs/`.
- The custom Nginx configuration template exists at `nginx/templates/conf.d/default.conf.template`.

The deployment can be started using:

```bash
docker compose up -d --build postgres redis sqli waf
```

Check the container status:

```bash
docker compose ps
```

Inspect the WAF container logs:

```bash
docker compose logs --tail=100 waf
```

The WAF container should remain running without repeated restarts or configuration errors.

The deployment does not require a separate Nginx container because Nginx is integrated into the WAF image.

Ollama and Attacker Bot are separate supporting services and are not required for the basic WAF deployment and validation.

## 8. Functional Verification

The following commands can be used to verify the WAF implementation.

**HTTP-to-HTTPS redirection:**

```bash
curl -sSI http://127.0.0.1:8080/ -H 'Host: lab.test'
```

Expected result: HTTP 301 redirection to the HTTPS endpoint.

**HTTPS access:**

```bash
curl -skI --resolve lab.test:8443:127.0.0.1 https://lab.test:8443/
```

Expected result: Successful HTTP response from the application.

The `-k` option skips certificate verification and therefore does not validate the certificate trust chain.

**WAF-to-backend connectivity:**

```bash
docker compose exec waf curl -sS -o /dev/null -w 'HTTP Status: %{http_code}\n' http://sqli:8080/
```

Expected result: HTTP 200 from the backend application.

**WAF container status:**

```bash
docker compose ps waf
```

Expected result: The WAF container remains running and reports a healthy status.

**Audit log verification:**

```bash
docker compose logs --tail=100 waf
```

The output can be inspected for ModSecurity audit events and blocking-related log entries.

## 9. Implementation Scope

The current implementation focuses on deploying and validating an application-layer WAF using Nginx, ModSecurity v3, and OWASP CRS 3.3.10.

The implementation includes:

- Integrated Nginx and ModSecurity deployment.
- HTTPS termination and HTTP-to-HTTPS redirection.
- Reverse proxy integration with DVPWA.
- OWASP CRS request inspection.
- Blocking Mode enforcement.
- JSON audit logging.
- Docker network segmentation.
- Initial security detection and blocking validation.

The implementation is intended for a controlled laboratory environment.

Production deployment considerations such as certificate lifecycle management, high availability, resource scaling, log retention, monitoring, and comprehensive performance evaluation remain outside the current scope.

LLM-based security log analysis is planned as a separate integration and is not part of the WAF implementation itself.
