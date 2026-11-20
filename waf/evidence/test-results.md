# WAF Testing Results

## 1. Executive Summary

The Web Application Firewall (WAF) validation was conducted using ModSecurity v3 integrated with OWASP CRS 3.3.10.

Six attack scenarios were evaluated under two operating modes: DetectionOnly and Blocking Mode.

DetectionOnly testing demonstrated that the WAF could inspect incoming requests and generate security events without actively blocking them.

Subsequent Blocking Mode validation demonstrated that all six tested attack scenarios were detected and blocked, returning HTTP 403 responses.

Normal application connectivity was also validated through the WAF, with successful HTTP 200 responses from the backend application.

These results represent validation under controlled laboratory conditions and do not establish comprehensive protection against all web application attacks.

## 2. Test Environment

| Parameter | Value |
|---|---|
| WAF Engine | ModSecurity v3 |
| WAF Image | `owasp/modsecurity-crs:3.3.10-nginx-202608131208` |
| Nginx Version | 1.30.4 |
| ModSecurity Connector | 1.0.4 |
| Ruleset | OWASP CRS 3.3.10 |
| Paranoia Level | 1 |
| Inbound Anomaly Threshold | 5 |
| Backend | DVPWA |
| Reverse Proxy | Integrated Nginx |
| Access Protocol | HTTPS |
| Host HTTPS Port | 8443 |
| Operating Modes | DetectionOnly and Blocking |

## 3. Baseline Test

Normal application requests and connectivity were tested during WAF validation.

| Test | Expected Result | Observed Result |
|---|---|---|
| Normal application request through WAF | HTTP 200 | HTTP 200 |
| HTTP-to-HTTPS redirection | HTTP 301 | HTTP 301 |
| HTTPS access through WAF | Successful response | HTTP 200 |
| WAF-to-backend connectivity | Successful response | HTTP 200 |

The baseline results indicate that normal application access remained functional through the WAF.

## 4. DetectionOnly Results

In DetectionOnly mode, ModSecurity inspected incoming requests and generated security events without actively blocking them.

The following rule IDs and anomaly scores were recorded in the audit log evidence:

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
- Rule 949110 indicates that the inbound anomaly score exceeded the configured threshold.

The triggering of a rule associated with command execution does not demonstrate that a command was successfully executed by the backend.

## 5. Blocking Mode Results

After setting `MODSEC_RULE_ENGINE` to `On`, all six attack scenarios were validated under Blocking Mode.

All tested malicious requests returned HTTP 403 and were recorded as interrupted transactions in the ModSecurity audit logs.

| ID | Attack Scenario | HTTP Response | Anomaly Score | Triggered Rule IDs | Result |
|---|---|---:|---:|---|---|
| WAF-01 | SQL Injection | 403 | 5 | 942100, 949110 | Blocked |
| WAF-02 | XSS | 403 | 15 | 941100, 941110, 941160, 949110 | Blocked |
| WAF-03 | Path Traversal | 403 | 30 | 930100, 930110, 930120, 932160, 949110 | Blocked |
| WAF-04 | Command Injection | 403 | 15 | 930120, 932100, 932160, 949110 | Blocked |
| WAF-05 | Local File Inclusion | 403 | 30 | 930100, 930110, 930120, 932160, 949110 | Blocked |
| WAF-06 | Security Scanner User-Agent | 403 | 5 | 913100, 949110 | Blocked |

### 5.1 Blocking Observations

All six tested attack scenarios received HTTP 403 responses in Blocking Mode.

The audit logs confirmed the corresponding triggered rules, anomaly scores, transaction identifiers, and interruption status.

The observed anomaly scores ranged from 5 to 30, reaching or exceeding the configured inbound threshold of 5.

Normal application connectivity remained functional, with successful HTTP 200 responses through the WAF.

## 6. Comparative Analysis

| Evaluation | DetectionOnly | Blocking Mode |
|---|---|---|
| Request inspection | Enabled | Enabled |
| Attack detection | Observed in all 6 scenarios | Observed in all 6 scenarios |
| Audit event generation | Enabled | Enabled |
| Malicious request blocking | Disabled | Enabled |
| Attack response | Not actively blocked by ModSecurity | HTTP 403 |
| Normal request | Successful application response | HTTP 200 observed |

### 6.1 Key Findings

1. ModSecurity integrated with OWASP CRS successfully identified all six tested attack patterns.
2. The inbound anomaly score threshold of 5 was reached in every tested scenario.
3. Blocking Mode successfully rejected all six tested malicious requests with HTTP 403 responses.
4. Audit logs provided structured evidence of triggered rule IDs, anomaly scores, transaction identifiers, and blocking decisions.
5. Normal application connectivity remained functional during WAF validation.
6. The integrated Nginx and ModSecurity deployment successfully performed reverse proxy, TLS termination, request inspection, and blocking within a single WAF container.

The results demonstrate the functional detection and blocking capabilities of the implemented WAF under the tested laboratory conditions.

## 7. Evidence and Limitations

The validation evidence is maintained in the following files:

| Evidence | Description |
|---|---|
| `infrastructure.txt` | Container status, WAF versions, loaded rules, and configuration |
| `connectivity-tls.txt` | HTTP redirection, HTTPS access, and backend connectivity |
| `security-blocking.txt` | Blocking-related ModSecurity log observations |
| `security-detection-audit.json` | Structured audit events for selected attack transactions |
| `security-detection-audit-extra.json` | Additional structured audit events for selected attack transactions |

The test evaluates six representative attack patterns under a controlled laboratory environment.

The results do not establish complete protection against all variants of the tested attack categories.

The validation does not constitute a comprehensive false-positive assessment, performance benchmark, or full OWASP application security assessment.

Further testing should include legitimate application workflows, payload variations, evasion techniques, false-positive analysis, and performance measurements.

## 8. References

- [OWASP ModSecurity Core Rule Set](https://coreruleset.org/)
- [ModSecurity](https://modsecurity.org/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
