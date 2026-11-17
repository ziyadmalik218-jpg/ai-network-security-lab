# Web Application Firewall (WAF)

## Overview

This directory contains the technical documentation and testing evidence for the Web Application Firewall implementation in the AI-Enhanced Automated Network Defense project.

The WAF uses ModSecurity v3 integrated with OWASP Core Rule Set (CRS) 3.3.10 to inspect incoming HTTP requests and block detected malicious traffic.

## Architecture

The request processing flow is:

```text
Client
  |
  | HTTPS :8443
  v
Nginx (TLS Termination)
  |
  | HTTP :8080
  v
ModSecurity + OWASP CRS
  |
  | HTTP :8080
  v
DVPWA Backend
```

## Technology Stack

| Component | Technology |
|---|---|
| WAF Engine | ModSecurity v3 |
| Ruleset | OWASP CRS 3.3.10 |
| WAF Container | `owasp/modsecurity-crs:3.3.10-nginx-202608131208` |
| Reverse Proxy | Nginx Stable Alpine |
| Backend | DVPWA |
| Deployment | Docker Compose |
| Audit Logging | JSON via Docker stdout |

## Implementation Configuration

- ModSecurity Rule Engine: `On`
- OWASP CRS Paranoia Level: `1`
- Inbound Anomaly Score Threshold: `5`
- Audit Engine: `On`
- Audit Log Format: `JSON`
- Audit Log Type: `Serial`

The current deployment operates in Blocking Mode.

## Documentation

| Document | Description |
|---|---|
| [Architecture](documentation/architecture.md) | Network architecture, traffic flow, and Docker network segmentation |
| [Implementation](documentation/implementation.md) | ModSecurity, OWASP CRS, Nginx, and Docker configuration |
| [Testing Methodology](documentation/testing-methodology.md) | Test environment, scenarios, and procedures |
| [Test Results](evidence/test-results.md) | DetectionOnly and Blocking Mode validation results |

## Initial Validation Results

Six attack scenarios were evaluated:

1. SQL Injection
2. Cross-Site Scripting (XSS)
3. Path Traversal
4. Command Injection
5. Local File Inclusion (LFI)
6. Security Scanner User-Agent Detection

All six scenarios were detected in DetectionOnly mode and returned HTTP 403 in Blocking Mode.

Normal application requests continued to return HTTP 200.

These findings represent initial validation under controlled laboratory conditions, not comprehensive security assurance.

## Directory Structure

```text
waf/
├── README.md
├── config/
├── rules/
├── logs/
├── documentation/
└── evidence/
```

## Log Integration

ModSecurity audit logs are configured in JSON format and written to Docker standard output.

These structured security events can serve as input for downstream security analysis and future LLM integration.

LLM integration is outside the scope of this WAF implementation.

Raw logs should not be committed to the repository without sanitization.

## References

- [OWASP ModSecurity Core Rule Set](https://coreruleset.org/)
- [ModSecurity](https://modsecurity.org/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
