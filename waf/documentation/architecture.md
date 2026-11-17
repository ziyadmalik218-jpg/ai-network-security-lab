# WAF Architecture

## 1. Architecture Overview

The Web Application Firewall (WAF) is deployed as an intermediary security layer between the Nginx reverse proxy and the Damn Vulnerable Python Web Application (DVPWA).

The architecture uses Nginx as the TLS termination point, while ModSecurity with OWASP Core Rule Set (CRS) inspects incoming HTTP requests before they reach the backend application.

## 2. Traffic Flow

The request processing flow is:

```text
                         CLIENT
                            |
                            | HTTPS
                            | Port 8443 (Host)
                            v
                  +---------------------+
                  |    NGINX PROXY      |
                  |   TLS Termination   |
                  |   Port 443 (Inside) |
                  +---------------------+
                            |
                            | HTTP
                            | Port 8080
                            v
                  +---------------------+
                  |     MODSECURITY     |
                  |         WAF         |
                  |    OWASP CRS 3.3.10 |
                  +---------------------+
                            |
                   Request Inspection
                            |
                  +---------+---------+
                  |                   |
               Allowed              Blocked
                  |                   |
                  v                   v
          +---------------+      HTTP 403
          |  DVPWA APP    |      Forbidden
          |   Port 8080   |
          +---------------+
                  |
                  v
             HTTP Response
                  |
                  v
                CLIENT
```

## 3. Component Description

### 3.1 Nginx Reverse Proxy

Nginx acts as the entry point for incoming client connections.

Responsibilities:

- Terminates HTTPS connections.
- Uses the configured TLS certificate.
- Redirects HTTP traffic to HTTPS.
- Forwards requests to the WAF service.
- Receives and returns responses through the reverse proxy.

### 3.2 ModSecurity WAF

ModSecurity operates as the application-layer inspection engine.

Responsibilities:

- Inspects incoming HTTP requests.
- Evaluates requests against OWASP CRS rules.
- Detects common web application attack patterns.
- Blocks requests when the configured anomaly score threshold is reached.
- Produces audit logs in JSON format.

### 3.3 OWASP Core Rule Set

The implementation uses OWASP CRS version 3.3.10.

The configured paranoia level is 1, and the inbound anomaly score threshold is 5.

The ruleset provides detection capabilities for common attack categories, including SQL injection, cross-site scripting, protocol violations, and local file inclusion or path traversal patterns.

### 3.4 Backend Application

DVPWA acts as the protected backend application.

The application is accessible internally through the Docker network and receives requests forwarded by the WAF.

## 4. Docker Network Segmentation

The architecture uses separate Docker networks to control communication between services.

| Network | Connected Components | Purpose |
|---|---|---|
| `frontend_network` | Nginx | Frontend connectivity |
| `nginx_waf_network` | Nginx, WAF | Proxy-to-WAF communication |
| `waf_app_network` | WAF, DVPWA | WAF-to-backend communication |
| `backend_network` | DVPWA and supporting backend services | Backend connectivity |

The backend_network is configured with Docker's internal: true option. This restricts external connectivity through this network and helps isolate backend services from direct external access.

The WAF acts as the controlled application-layer gateway between the reverse proxy and the backend application.

## 5. Port Configuration

| Component | Port | Description |
|---|---:|---|
| Nginx (Host) | 8443 | HTTPS access |
| Nginx (Container) | 443 | TLS listener |
| Nginx (Host) | 8080 | HTTP redirect listener |
| WAF (Container) | 8080 | HTTP inspection endpoint |
| DVPWA (Container) | 8080 | Backend application |

Host port mappings are bound to `127.0.0.1` for local lab access.

## 6. Security Processing

The WAF applies the following processing logic:

1. Nginx receives an HTTPS request.
2. Nginx terminates TLS and forwards the HTTP request to the WAF.
3. ModSecurity inspects the request using OWASP CRS.
4. The request is evaluated against applicable security rules.
5. Requests that satisfy the blocking criteria receive HTTP 403.
6. Permitted requests are forwarded to DVPWA.
7. The response is returned through Nginx to the client.

## 7. Logging Architecture

ModSecurity audit logging is configured with:

- Audit engine: On
- Audit log format: JSON
- Audit log type: Serial
- Audit log destination: Standard output (`/dev/stdout`)

The logs can be retrieved through Docker container logs and used as a potential input for downstream security analysis.

## 8. Architecture Scope and Limitations

This architecture represents the current local laboratory implementation.

The WAF provides request inspection and blocking capabilities at the HTTP application layer. It does not replace network-level security controls or secure coding practices within the backend application.

LLM-based log analysis is planned as a separate integration component and is not included in the current WAF deployment.
