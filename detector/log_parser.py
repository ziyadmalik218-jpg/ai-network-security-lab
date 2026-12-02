import json
from datetime import datetime, timezone


def _safe_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _extract_message_text(message):
    if isinstance(message, str):
        return message

    if isinstance(message, dict):
        return (
            message.get("message")
            or (json.dumps(message.get("details"), ensure_ascii=False) if message.get("details") else None)
            or json.dumps(message, ensure_ascii=False)
        )

    return str(message)


def _extract_rule_id(message):
    if not isinstance(message, dict):
        return None

    # ModSecurity audit messages commonly expose ruleId in details.
    details = message.get("details")

    if isinstance(details, dict):
        rule_id = details.get("ruleId") or details.get("rule_id")
        if rule_id:
            return str(rule_id)

    if message.get("id"):
        return str(message["id"])

    if isinstance(details, str):
        for marker in ('id "', "id '", "id "):
            if marker in details:
                value = details.split(marker, 1)[1]
                return value.split('"', 1)[0].split("'", 1)[0].split()[0]

    return None


def parse_transaction(raw_event):
    """
    Parse one ModSecurity JSON audit-log transaction.

    Accepts:
      - JSON string containing one transaction
      - Python dictionary containing one transaction

    Returns a normalized event dictionary.
    """

    if isinstance(raw_event, str):
        raw_event = json.loads(raw_event)

    if not isinstance(raw_event, dict):
        raise ValueError("Audit event must be a JSON object")

    transaction = raw_event.get("transaction", raw_event)

    if not isinstance(transaction, dict):
        raise ValueError("Missing or invalid transaction object")

    request = transaction.get("request") or {}
    response = transaction.get("response") or {}
    producer = transaction.get("producer") or {}
    messages = transaction.get("messages") or []

    if not isinstance(request, dict):
        request = {}

    if not isinstance(response, dict):
        response = {}

    if not isinstance(messages, list):
        messages = []

    http_status = _safe_int(response.get("http_code"))
    is_interrupted = transaction.get("is_interrupted")
    if type(is_interrupted) is not bool:
        is_interrupted = None

    message_texts = [
        _extract_message_text(message)
        for message in messages
    ]

    triggered_rules = [
        rule_id
        for rule_id in (
            _extract_rule_id(message) for message in messages
        )
        if rule_id is not None
    ]

    # Extract rule evidence and anomaly score.
    rule_evidence = []

    for message in messages:
        if not isinstance(message, dict):
            continue

        details = message.get("details") or {}

        if not isinstance(details, dict):
            details = {}

        rule_evidence.append({
            "rule_id": _extract_rule_id(message),
            "message": message.get("message"),
            "severity": details.get("severity"),
            "data": details.get("data"),
            "match": details.get("match"),
            "details": details,
            "file": details.get("file"),
            "line_number": details.get("lineNumber"),
            "tags": details.get("tags") or [],
        })

    anomaly_score = None

    for text in message_texts:
        marker = "Total Score:"
        if marker in text:
            score_text = text.split(marker, 1)[1].strip()
            score_text = score_text.split(")", 1)[0].strip()
            anomaly_score = _safe_int(score_text)

            if anomaly_score is not None:
                break

    blocking_rule = None

    if is_interrupted:
        for evidence in rule_evidence:
            if (
                evidence["rule_id"] == "949110"
                or "Anomaly Score Exceeded" in (evidence["message"] or "")
            ):
                blocking_rule = evidence["rule_id"]
                break

    # Conservative classification: do not infer a ModSecurity block
    # from HTTP 403 alone.
    if is_interrupted:
        event_type = "blocked"
    elif messages:
        event_type = "detected"
    elif http_status == 403:
        event_type = "http_403_unclassified"
    elif is_interrupted is False and http_status is not None:
        event_type = "normal"
    else:
        event_type = "unknown"

    user_agent = (
        request.get("headers", {}).get("user-agent")
        if isinstance(request.get("headers"), dict)
        else None
    )

    traffic_type = (
        "healthcheck"
        if user_agent == "healthcheck"
        or request.get("uri") == "/healthz"
        else "application"
    )

    return {
        "event_id": transaction.get("unique_id"),
        "timestamp": transaction.get("time_stamp"),
        "client": {
            "ip": transaction.get("client_ip"),
            "port": transaction.get("client_port"),
        },
        "server": {
            "ip": transaction.get("host_ip"),
            "port": transaction.get("host_port"),
            "hostname": request.get("hostname"),
        },
        "request": {
            **request,
            "body": request.get("body"),
            "method": request.get("method"),
            "uri": request.get("uri"),
            "http_version": request.get("http_version"),
            "headers": request.get("headers") or {},
        },
        "response": {
            **response,
            "http_status": http_status,
            "headers": response.get("headers") or {},
        },
        "detection": {
            "event_type": event_type,
            "is_interrupted": is_interrupted,
            "messages": message_texts,
            "triggered_rules": triggered_rules,
            "anomaly_score": anomaly_score,
	    "rule_evidence": rule_evidence,
            "blocking_rule": blocking_rule,
        },
        "traffic_type": traffic_type,
        "server_id": transaction.get("server_id"),
        "audit_messages": messages,
        "producer": {
            **producer,
            "modsecurity": producer.get("modsecurity"),
            "connector": producer.get("connector"),
            "components": producer.get("components") or [],
        },
    }


def parse_json_line(line):
    """
    Parse one newline-delimited JSON audit-log record.
    Returns None for an empty line.
    """
    if not line or not line.strip():
        return None

    return parse_transaction(line)


def main():
    import sys

    for line_number, line in enumerate(sys.stdin, start=1):
        try:
            event = parse_json_line(line)
            if event is not None:
                print(json.dumps(event, ensure_ascii=False))
        except (json.JSONDecodeError, ValueError) as exc:
            print(
                f"Parse error at line {line_number}: {exc}",
                file=sys.stderr,
            )


if __name__ == "__main__":
    main()
