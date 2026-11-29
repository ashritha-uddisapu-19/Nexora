
import re
from collections import Counter


def get_value(alert, keys):
    """Find a value using possible field names."""
    for key in keys:
        value = alert.get(key)
        if value not in (None, ""):
            return value
    return None


def extract_from_message(message, patterns):
    """Extract an IP address from an alert message."""
    if not isinstance(message, str):
        return None

    for pattern in patterns:
        match = re.search(pattern, message, re.IGNORECASE)
        if match:
            return match.group(1)

    return None


def extract_alert_features(alerts, asset_criticality_map=None):
    """Extract the six required features from security alerts."""

    asset_criticality_map = asset_criticality_map or {}

    source_pattern = [
        r"(?:src|source)[ _-]?ip[=: ]+(\d{1,3}(?:\.\d{1,3}){3})",
        r"from\s+(\d{1,3}(?:\.\d{1,3}){3})"
    ]

    destination_pattern = [
        r"(?:dst|dest|destination)[ _-]?ip[=: ]+(\d{1,3}(?:\.\d{1,3}){3})",
        r"to\s+(\d{1,3}(?:\.\d{1,3}){3})"
    ]

    # Count alerts from each source IP.
    source_counts = Counter()

    for alert in alerts:
        source_ip = get_value(
            alert, ["source_ip", "src_ip", "src", "source"]
        )

        if not source_ip:
            source_ip = extract_from_message(
                alert.get("message", ""), source_pattern
            )

        if source_ip:
            source_counts[source_ip] += 1

    extracted_features = []

    for alert in alerts:
        message = alert.get("message", "")

        source_ip = get_value(
            alert, ["source_ip", "src_ip", "src", "source"]
        )
        destination_ip = get_value(
            alert, ["destination_ip", "dest_ip", "dst_ip", "destination", "dst"]
        )

        if not source_ip:
            source_ip = extract_from_message(message, source_pattern)

        if not destination_ip:
            destination_ip = extract_from_message(message, destination_pattern)

        severity = get_value(alert, ["severity", "priority"])
        alert_type = get_value(
            alert, ["alert_type", "event_type", "category", "type", "signature"]
        )

        asset = destination_ip or alert.get("host")

        features = {
            "source": source_ip or "unknown",
            "destination": destination_ip or "unknown",
            "asset_criticality": (
                alert.get("asset_criticality")
                or asset_criticality_map.get(asset, "unknown")
            ),
            "severity": severity if severity is not None else "unknown",
            "frequency": source_counts.get(source_ip, 1),
            "alert_type": alert_type or "unknown"
        }

        extracted_features.append(features)

    return extracted_features
