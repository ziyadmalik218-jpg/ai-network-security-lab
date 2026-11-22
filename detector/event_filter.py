from copy import deepcopy


def classify_event(event):
    """
    Classify a normalized event without discarding it.

    Every input event is returned with additional classification metadata.
    """

    result = deepcopy(event)

    detection = result.get("detection") or {}
    request = result.get("request") or {}

    event_type = detection.get("event_type", "unknown")
    traffic_type = result.get("traffic_type", "application")
    http_status = (result.get("response") or {}).get("http_status")

    if event_type == "blocked":
        category = "blocked"
        priority = "high"
        requires_analysis = True
        reason = "Request interrupted by the security engine."

    elif event_type == "detected":
        category = "detected"
        priority = "high"
        requires_analysis = True
        reason = "ModSecurity detection messages were recorded."

    elif event_type == "http_403_unclassified":
        category = "http_403_unclassified"
        priority = "medium"
        requires_analysis = True
        reason = "HTTP 403 response without confirmed ModSecurity evidence."

    elif traffic_type == "healthcheck":
        category = "healthcheck"
        priority = "low"
        requires_analysis = False
        reason = "Internal healthcheck transaction."

    elif event_type == "normal":
        category = "normal"
        priority = "low"
        requires_analysis = False
        reason = "No ModSecurity detection evidence recorded."

    else:
        category = "unknown"
        priority = "medium"
        requires_analysis = True
        reason = "Event could not be confidently classified."

    result["classification"] = {
        "category": category,
        "priority": priority,
        "requires_analysis": requires_analysis,
        "reason": reason,
    }

    return result


def process_events(events):
    """
    Classify all events. No event is discarded.
    """
    return [classify_event(event) for event in events]
