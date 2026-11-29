
def classify_severity(alert):
    """
    Classify alert severity using predefined security rules.
    Returns severity level and explanation.
    """

    message = str(alert.get("message", "")).lower()
    category = str(alert.get("category", "")).lower()
    event_type = str(alert.get("event_type", "")).lower()
    action = str(alert.get("action", "")).lower()
    severity = str(alert.get("severity", "")).strip()

    # Rule 1: Preserve existing Suricata severity
    if severity in ("1", "2", "3"):
        levels = {
            "1": "High",
            "2": "Medium",
            "3": "Low"
        }
        return levels[severity], "Based on existing alert severity"

    # Rule 2: Authentication failures
    if any(word in message for word in [
        "failed password",
        "login failure",
        "authentication failure",
        "res=failed",
        "pam:authentication"
    ]):
        return "High", "Authentication failure detected"

    # Rule 3: Privileged system activity
    if (
        "sudo" in message
        or "privilege escalation" in message
        or 'user=root' in message
    ):
        return "Medium", "Privileged system activity detected"

    # Rule 4: Suspicious network activity
    if any(word in category + " " + message for word in [
        "information leak",
        "bad traffic",
        "unusual udp",
        "service discovery"
    ]):
        return "Medium", "Suspicious network activity detected"

    # Rule 5: Firewall blocked traffic
    if action == "block":
        return "Low", "Firewall blocked the network traffic"

    # Rule 6: Normal informational events
    if any(word in message for word in [
        "session",
        "state change",
        "systemctl status"
    ]):
        return "Low", "Informational system event"

    return "Unknown", "Insufficient information to classify"
