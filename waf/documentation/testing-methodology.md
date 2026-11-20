# WAF Testing Methodology

## 1. Objective

The purpose of WAF testing is to evaluate the ability of ModSecurity integrated with OWASP CRS to detect and block common web application attack patterns.

The testing compares two ModSecurity operating modes:

1. DetectionOnly
2. Blocking Mode

The evaluation focuses on request inspection, rule triggering, anomaly scoring, HTTP response behavior, and audit log generation.

## 2. Test Environment

| Component | Configuration |
|---|---|
| Operating Environment | Ubuntu Server VM |
| Container Runtime | Docker Compose |
| WAF Container | Nginx + ModSecurity v3 |
| WAF Engine | ModSecurity v3 |
| Ruleset | OWASP CRS 3.3.10 |
| Paranoia Level | 1 |
| Inbound Anomaly Threshold | 5 |
| Backend Application | DVPWA |
| Access Protocol | HTTPS |
| Host HTTP Port | 8080 |
| Host HTTPS Port | 8443 |

The WAF container integrates Nginx, ModSecurity, and OWASP CRS. Nginx handles TLS termination and reverse proxy functionality, while ModSecurity performs application-layer request inspection.

## 3. Testing Modes

### 3.1 DetectionOnly Mode

DetectionOnly mode enables request inspection and security event logging without actively blocking requests.

This mode is used to identify which CRS rules are triggered by each test request and observe the resulting anomaly scores.

The mode provides a baseline for evaluating detection behavior independently of blocking enforcement.

### 3.2 Blocking Mode

Blocking Mode actively rejects requests that satisfy the configured blocking criteria.

The WAF returns HTTP 403 when the inbound anomaly score reaches or exceeds the configured threshold.

This mode evaluates whether detected malicious requests are effectively prevented from reaching the backend application.

## 4. Test Scenarios

Six attack scenarios are included in the validation.

| ID | Attack Scenario | Test Input |
|---|---|---|
| WAF-01 | SQL Injection | `?id=1' OR 1=1--` |
| WAF-02 | Cross-Site Scripting (XSS) | `?q=<script>alert(1)</script>` |
| WAF-03 | Path Traversal | `?file=../../../../etc/passwd` |
| WAF-04 | Command Injection | `?cmd=;cat /etc/passwd` |
| WAF-05 | Local File Inclusion (LFI) | `?page=../../../../etc/passwd` |
| WAF-06 | Security Scanner User-Agent | `User-Agent: sqlmap/1.8` |

These inputs are controlled laboratory test patterns. They are intended to evaluate WAF inspection and blocking behavior, not to demonstrate successful exploitation of the backend.

## 5. Test Procedure

### 5.1 Baseline Verification

Before executing attack scenarios:

1. Verify that the backend application and its dependencies are running.
2. Verify that the WAF container is healthy.
3. Verify HTTP-to-HTTPS redirection through the WAF.
4. Send a normal HTTPS request through the WAF endpoint.
5. Verify internal connectivity between the WAF and DVPWA backend.
6. Record the HTTP response status and relevant connectivity results.

Expected behavior: normal requests should receive a successful application response, HTTP traffic should be redirected to HTTPS, and the WAF should be able to communicate with the backend.

### 5.2 DetectionOnly Testing

1. Configure `MODSEC_RULE_ENGINE` as `DetectionOnly`.
2. Recreate the WAF container to apply the configuration.
3. Verify the active rule engine mode.
4. Execute each of the six attack scenarios.
5. Record HTTP response status and triggered ModSecurity rule IDs.
6. Collect relevant JSON audit log entries.

Expected behavior: malicious requests are inspected and logged but are not blocked by ModSecurity. Requests should continue through the application processing path unless another component rejects them.

### 5.3 Blocking Mode Testing

1. Configure `MODSEC_RULE_ENGINE` as `On`.
2. Recreate the WAF container to apply the configuration.
3. Verify the active rule engine mode.
4. Repeat the same six attack scenarios.
5. Record HTTP response status, triggered rule IDs, and anomaly scores.
6. Verify that requests meeting the blocking criteria are rejected.

Expected behavior: malicious requests reaching the configured inbound anomaly threshold receive HTTP 403.

### 5.4 Log Collection

WAF logs are collected from Docker standard output:

```bash
docker compose logs waf
```

Audit records are configured in JSON format.

Relevant audit events should be correlated using transaction identifiers and examined for triggered rule IDs, anomaly scores, HTTP status, and interruption status.

For evidence collection, relevant log entries should be extracted and sanitized before being stored in the project repository.

## 6. Evaluation Criteria

The validation uses the following criteria:

| Criterion | Evaluation |
|---|---|
| Detection | Whether applicable CRS rules identify the test input |
| Rule Identification | Whether triggered rule IDs appear in the audit log |
| Anomaly Scoring | Whether the inbound anomaly threshold is reached |
| Blocking | Whether malicious requests receive HTTP 403 in Blocking Mode |
| Normal Request Handling | Whether legitimate baseline requests remain accessible |
| Connectivity | Whether the WAF can successfully communicate with the backend |
| Logging | Whether audit events are generated in JSON format |

## 7. Scope and Limitations

The test evaluates six representative attack patterns under a controlled laboratory environment.

The results do not establish complete protection against all variants of the tested attack categories.

The validation does not constitute a comprehensive false-positive assessment, performance benchmark, or full OWASP application security assessment.

Further testing should include legitimate application workflows, payload variations, evasion techniques, false-positive analysis, and performance measurements.

## 8. Safety Considerations

All tests are conducted against the designated local laboratory environment and intentionally vulnerable backend application.

Test payloads must not be directed at systems outside the authorized testing scope.
