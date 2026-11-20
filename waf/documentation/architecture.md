# WAF Architecture

## 1. Architecture Overview

The Web Application Firewall (WAF) is deployed as an intermediary security layer between external clients and the Damn Vulnerable Python Web Application (DVPWA).

The architecture uses Nginx integrated with ModSecurity and OWASP Core Rule Set (CRS) within a single WAF container.

Nginx acts as the entry point and TLS termination point, while ModSecurity inspects incoming HTTP requests using OWASP CRS rules before forwarding permitted requests to the backend application.

The WAF also operates as a reverse proxy, eliminating the need for a separate Nginx reverse proxy container.

The deployment uses separate Docker networks to isolate frontend components, WAF-to-application communication, and backend services.

## 2. Traffic Flow

The request processing flow is:

```text
                         CLIENT
                            |
                            | HTTP :8080 / HTTPS :8443
                            v
              +-----------------------------+
              |       WAF CONTAINER         |
              |                             |
              |  +-----------------------+  |
              |  |        NGINX          |  |
              |  |                       |  |
              |  |   HTTP Redirection    |  |
              |  |   TLS Termination     |  |
              |  |   Reverse Proxy       |  |
              |  +-----------------------+  |
              |              |              |
              |              v              |
              |  +-----------------------+  |
              |  |     MODSECURITY       |  |
              |  |      WAF ENGINE       |  |
              |  |                       |  |
              |  |    OWASP CRS 3.3.10   |  |
              |  +-----------------------+  |
              +-----------------------------+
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

HTTP requests received on the HTTP listener are redirected to HTTPS before application processing.

HTTPS requests undergo TLS termination and ModSecurity inspection within the integrated WAF container. Requests permitted by the WAF are forwarded to DVPWA through the dedicated `waf_app_network`.

## 3. Component Description

### 3.1 Nginx Reverse Proxy

Nginx operates as the entry point within the WAF container.

Responsibilities:

- Terminates HTTPS connections.
- Uses the configured TLS certificate.
- Redirects HTTP traffic to HTTPS.
- Integrates with the ModSecurity inspection engine.
- Proxies permitted requests to the DVPWA backend.
- Receives and returns application responses to clients.

### 3.2 ModSecurity WAF

ModSecurity operates as the application-layer inspection engine integrated with Nginx.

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

The application is accessible internally through the `waf_app_network` and receives permitted requests forwarded by the WAF.

DVPWA is also connected to the internal `backend_network` to communicate with PostgreSQL and Redis.

The backend application is not directly exposed through a public host port in the current local deployment.

## 4. Docker Network Segmentation

The architecture uses separate Docker networks to control communication between frontend components, the WAF, and backend services.

| Network | Connected Components | Purpose |
|---|---|---|
| `frontend_network` | WAF, Ollama, Attacker Bot | Frontend component communication |
| `waf_app_network` | WAF, DVPWA | WAF-to-application communication |
| `backend_network` | DVPWA, PostgreSQL, Redis | Internal application and backend service communication |
| `nginx_waf_network` | None | Declared but currently unused |

The `backend_network` is configured with Docker's `internal: true` option. This restricts external connectivity through this network and helps isolate backend services from direct external access.

The WAF is connected to both `frontend_network` and `waf_app_network`, allowing it to act as the application-layer gateway between incoming traffic and the backend application.

DVPWA is connected to both `waf_app_network` and `backend_network`. This allows the application to receive permitted requests from the WAF while communicating with PostgreSQL and Redis through the internal backend network.

Ollama and Attacker Bot are connected to `frontend_network`. They are supporting components for the broader AI-enhanced network defense project and are not part of the WAF request inspection engine itself.

## 5. Port Configuration

| Component | Port | Description |
|---|---:|---|
| WAF (Host) | 8080 | HTTP-to-HTTPS redirection |
| WAF (Host) | 8443 | HTTPS access |
| WAF (Container) | 8080 | HTTP listener |
| WAF (Container) | 8443 | HTTPS listener |
| DVPWA (Container) | 8080 | Backend application |

Host port mappings are bound to `127.0.0.1` for local laboratory access.

The backend application is accessed internally through Docker networking rather than direct host port exposure.

## 6. Security Processing

The WAF applies the following processing logic:

1. Nginx receives an incoming HTTP or HTTPS request.
2. HTTP requests are redirected to HTTPS.
3. Nginx terminates TLS for HTTPS connections.
4. ModSecurity inspects the request using OWASP CRS.
5. The request is evaluated against applicable security rules and anomaly score thresholds.
6. Requests that satisfy the blocking criteria receive HTTP 403.
7. Permitted requests are forwarded to DVPWA through `waf_app_network`.
8. DVPWA processes the request and communicates with backend services when required.
9. The application response is returned through the WAF to the client.

## 7. Logging Architecture

ModSecurity audit logging is configured with:

- Audit engine: On
- Audit log format: JSON
- Audit log type: Serial
- Audit log destination: Standard output (`/dev/stdout`)

The audit logs contain structured transaction information, including transaction identifiers, triggered rule IDs, anomaly scores, HTTP status, and interruption status.

The logs can be retrieved through Docker container logs and used as input for downstream security analysis and the Python Daemon Log Analyzer integration.

## 8. Architecture Scope and Limitations

This architecture represents the current local laboratory implementation.

The WAF provides HTTP application-layer request inspection and blocking capabilities. It does not replace network-level security controls or secure coding practices within the backend application.

The current deployment uses local TLS certificates and localhost-bound host port mappings for laboratory access. It is not intended to represent a production-ready deployment.

The `nginx_waf_network` is declared in Docker Compose but is not currently attached to any service.

LLM-based log analysis is planned as a separate integration component and is not included in the current WAF deployment.
