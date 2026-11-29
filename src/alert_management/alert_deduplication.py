
import json


def normalize_value(value):
    """Normalize values before comparing alerts."""

    if value is None:
        return ""

    value = str(value).strip().lower()

    if value in ("", "missing", "unknown", "none", "null"):
        return ""

    return value


def get_alert_fingerprint(alert):
    """
    Create a unique fingerprint for an alert.
    Timestamp is excluded so repeated copies of the
    same event can be identified.
    """

    important_fields = [
        "source",
        "host",
        "event_type",
        "src_ip",
        "dest_ip",
        "src_port",
        "dest_port",
        "category",
        "action",
        "severity",
        "message"
    ]

    fingerprint = {}

    for field in important_fields:
        fingerprint[field] = normalize_value(alert.get(field))

    return json.dumps(fingerprint, sort_keys=True)


def remove_duplicate_alerts(alerts):
    """
    Remove exact duplicate alerts while preserving
    different security events.

    Returns:
        unique_alerts: Alerts after duplicate removal
        duplicate_alerts: Alerts identified as duplicates
    """

    seen_alerts = set()

    unique_alerts = []
    duplicate_alerts = []

    for alert in alerts:

        fingerprint = get_alert_fingerprint(alert)

        if fingerprint in seen_alerts:
            duplicate_alerts.append(alert)

        else:
            seen_alerts.add(fingerprint)
            unique_alerts.append(alert)

    return unique_alerts, duplicate_alerts
