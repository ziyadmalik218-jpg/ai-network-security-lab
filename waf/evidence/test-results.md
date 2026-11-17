# WAF Testing Results

## 1. Executive Summary

The initial validation of the Web Application Firewall (WAF) was conducted using ModSecurity v3 integrated with OWASP CRS 3.3.10.

Six attack scenarios were tested under two operating modes: DetectionOnly and Blocking Mode.

The results demonstrate that the WAF detected all six tested attack patterns. After enabling Blocking Mode, all six malicious requests received HTTP 403 responses, while normal application requests continued to receive HTTP 200 responses.

These results represent initial validation in a controlled laboratory environment and do not establish comprehensive protection against all web application attacks.

## 2. Test Environment

| Parameter | Value |
|---|---|
| WAF Engine | ModSecurity v3 |
| Ruleset | OWASP CRS 3.3.10 |
| Paranoia Level | 1 |
| Inbound Anomaly Threshold | 5 |
| Backend | DVPWA |
| Reverse Proxy | Nginx |
| Access Protocol | HTTPS |
| Operating Modes | DetectionOnly and Blocking |

## 3. Baseline Test

Normal application requests were tested before and during attack validation.

| Test | Expected Result | Observed Result |
|---|---|---|
| Normal application request | HTTP 200 | HTTP 200 |
| Application health endpoint (`/healthz`) | HTTP 200 | HTTP 200 |

The baseline results indicate that normal application access remained functional during the initial validation.

## 4. DetectionOnly Results

In DetectionOnly mode, ModSecurity inspected incoming requests and generated security events without actively blocking them.

The following rule IDs and anomaly scores were observed in the audit logs:

| ID | Attack Scenario | Triggered Rule IDs | Anomaly Score |
|---|---|---|---:|
| WAF-01 | SQL Injection | 942100, 949110 | 5 |
| WAF-02 | XSS | 941100, 941110, 941160, 949110 | 15 |
| WAF-03 | Path Traversal | 930100, 930110, 930120, 932160, 949110 | 30 |
| WAF-04 | Command Injection | 930120, 932100, 932160, 949110 | 15 |
| WAF-05 | Local File Inclusion | 930100, 930110, 930120, 932160, 949110 | 30 |
| WAF-06 | Security Scanner User-Agent | 913100, 949110 | 5 |

Note: Rule 930110 was observed more than once in some audit records. The table lists unique rule IDs for readability.

### 4.1 Detection Observations

- SQL Injection triggered rule 942100, identifying an SQL injection pattern through libinjection.
- XSS triggered multiple rules associated with script-tag and HTML injection patterns.
- Path Traversal and LFI triggered rules associated with restricted file access and path traversal patterns.
- Command Injection triggered rules associated with command and operating-system command injection patterns.
- The `sqlmap/1.8` User-Agent triggered rule 913100, identifying a security scanner-associated User-Agent.

Rule 949110 indicates that the inbound anomaly score exceeded the configured threshold.

The triggering of a rule associated with command execution does not demonstrate that a command was successfully executed by the backend.

## 5. Blocking Mode Results

After changing `MODSEC_RULE_ENGINE` to `On`, all six attack scenarios were repeated.

| ID | Attack Scenario | HTTP Response | Triggered Rule IDs | Result |
|---|---|---:|---|---|
| WAF-01 | SQL Injection | 403 | 942100, 949110 | Blocked |
| WAF-02 | XSS | 403 | 941100, 941110, 941160, 949110 | Blocked |
| WAF-03 | Path Traversal | 403 | 930100, 930110, 930120, 932160, 949110 | Blocked |
| WAF-04 | Command Injection | 403 | 930120, 932100, 932160, 949110 | Blocked |
| WAF-05 | Local File Inclusion | 403 | 930100, 930110, 930120, 932160, 949110 | Blocked |
| WAF-06 | Security Scanner User-Agent | 403 | 913100, 949110 | Blocked |

### 5.1 Blocking Observations

All six tested attack requests received HTTP 403 responses in Blocking Mode.

The audit logs showed the corresponding detection rules and inbound anomaly score evaluation.

Normal application requests and the `/healthz` endpoint continued to return HTTP 200.

## 6. Comparative Analysis

| Evaluation | DetectionOnly | Blocking Mode |
|---|---|---|
| Request inspection | Enabled | Enabled |
| Attack detection | Observed in all 6 scenarios | Observed in all 6 scenarios |
| Audit event generation | Enabled | Enabled |
| Malicious request blocking | Disabled | Enabled |
| Attack response | Not actively blocked by ModSecurity | HTTP 403 |
| Normal request | HTTP 200 observed | HTTP 200 observed |

### 6.1 Key Findings

1. ModSecurity with OWASP CRS successfully identified all six tested attack patterns.
2. The inbound anomaly score threshold of 5 was reached in every tested scenario.
3. Blocking
