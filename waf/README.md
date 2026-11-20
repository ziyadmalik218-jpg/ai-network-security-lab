# Web Application Firewall (WAF)

## Overview

This directory contains the technical documentation and testing evidence for the Web Application Firewall implementation in the AI-Enhanced Automated Network Defense project.

The WAF uses Nginx integrated with ModSecurity v3 and OWASP Core Rule Set (CRS) 3.3.10 to inspect incoming HTTP requests and block detected malicious traffic.

The WAF operates as a reverse proxy, TLS termination point, and security inspection layer between external clients and the DVPWA backend.

## Architecture

The request processing flow is:

```text
Client
   |
   | HTTPS :8443
   v
Nginx + ModSecurity + OWASP CRS
   |
   | HTTP :8080
   v
DVPWA Backend
```

Nginx handles TLS termination and HTTP request forwarding, while ModSecurity and OWASP CRS inspect incoming requests before they reach the backend application.

## Technology Stack

| Component | Technology |
|---|---|
| WAF Engine | ModSecurity v3 |
| Ruleset | OWASP CRS 3.3.10 |
| WAF Container | `owasp/modsecurity-crs:3.3.10-nginx-202608131208` |
| Reverse Proxy | Nginx 1.30.4 (integrated in WAF container) |
| ModSecurity Connector | 1.0.4 |
| Backend | DVPWA |
| Deployment | Docker Compose |
| TLS Termination | Nginx |
| Audit Logging | JSON via Docker stdout |

## Implementation Configuration

- ModSecurity Rule Engine: `On`
- OWASP CRS Paranoia Level: `1`
- Inbound Anomaly Score Threshold: `5`
- Audit Engine: `On`
- Audit Log Format: `JSON`
- Audit Log Type: `Serial`

The current deployment operates in Blocking Mode.

The WAF container integrates Nginx and ModSecurity, eliminating the need for a separate reverse proxy container.

## Documentation

| Document | Description |
|---|---|
| [Architecture](documentation/architecture.md) | Network architecture, traffic flow, and Docker network segmentation |
| [Implementation](documentation/implementation.md) | ModSecurity, OWASP CRS, Nginx, and Docker configuration |
| [Testing Methodology](documentation/testing-methodology.md) | Test environment, scenarios, and procedures |
| [Test Results](evidence/test-results.md) | DetectionOnly and Blocking Mode validation results |

## Initial Validation Results

Six attack categories were evaluated using seven test requests:

1. SQL Injection (two payload variations)
2. Cross-Site Scripting (XSS)
3. Path Traversal
4. Command Injection
5. Local File Inclusion (LFI)
6. Security Scanner User-Agent Detection

The scenarios were evaluated in DetectionOnly and Blocking Mode.

In DetectionOnly Mode, the WAF inspected incoming requests and recorded detection events without enforcing request blocking.

In Blocking Mode, all tested attack requests were detected and blocked, returning HTTP 403 responses.

Normal application connectivity was also validated, with the backend returning HTTP 200 through the WAF.

These findings represent validation under controlled laboratory conditions, not comprehensive security assurance.

## Directory Structure

```text
waf/
├── README.md
├── documentation/
│   ├── architecture.md
│   ├── implementation.md
│   └── testing-methodology.md
├── evidence/
│   ├── connectivity-tls.txt
│   ├── infrastructure.txt
│   ├── security-blocking.txt
│   ├── security-detection-audit-extra.json
│   ├── security-detection-audit.json
│   └── test-results.md
└── rules/
    └── .gitkeep
```

## Log Integration

ModSecurity audit logs are configured in JSON format and written to Docker standard output.

The audit events contain structured information, including transaction identifiers, triggered rules, anomaly scores, HTTP status, and blocking decisions.

These structured security events can serve as input for downstream security analysis and future Python Daemon Log Analyzer integration.

LLM integration is outside the scope of this WAF implementation.

Raw logs should not be committed to the repository without sanitization.

## References

- [OWASP ModSecurity Core Rule Set](https://coreruleset.org/)
- [ModSecurity](https://modsecurity.org/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
