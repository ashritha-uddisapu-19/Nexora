
from collections import defaultdict


def correlate_alerts(alerts):
    """Group alerts sharing a valid source IP into incidents."""

    grouped_alerts = defaultdict(list)
    uncorrelated_alerts = []

    for alert in alerts:
        source = str(alert.get("source", "")).strip()

        if source.lower() in ("", "missing", "unknown", "none", "null"):
            uncorrelated_alerts.append(alert)
        else:
            grouped_alerts[source].append(alert)

    incidents = []

    for number, (source, related_alerts) in enumerate(
        grouped_alerts.items(), start=1
    ):
        incidents.append({
            "incident_id": f"INC-{number:03d}",
            "source": source,
            "alert_count": len(related_alerts),
            "alerts": related_alerts
        })

    return incidents, uncorrelated_alerts
