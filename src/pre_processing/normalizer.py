def normalize_event(event, source):

    normalized_event = {
        "timestamp": "Missing",
        "source": source,
        "host": "Missing",
        "event_type": "Missing",
        "src_ip": "Missing",
        "dest_ip": "Missing",
        "src_port": "Missing",
        "dest_port": "Missing",
        "severity": "Missing",
        "category": "Missing",
        "action": "Missing",
        "message": "Missing"
    }

    normalized_event["timestamp"] = event.get("timestamp", "Missing")
    normalized_event["host"] = event.get("host", "Missing")
    normalized_event["message"] = event.get("message", "Missing")

    if source == "authentication":
        normalized_event["event_type"] = "authentication"

    elif source == "endpoint":
        normalized_event["event_type"] = "endpoint"

    elif source == "firewall":
        normalized_event["event_type"] = "firewall"
        normalized_event["src_ip"] = event.get("src_ip", "Missing")
        normalized_event["dest_ip"] = event.get("dest_ip", "Missing")
        normalized_event["src_port"] = event.get("src_port", "Missing")
        normalized_event["dest_port"] = event.get("dest_port", "Missing")
        normalized_event["action"] = event.get("action", "Missing")
        normalized_event["message"] = event.get("protocol", "Missing")

    elif source == "suricata":
        normalized_event["event_type"] = "alert"
        normalized_event["src_ip"] = event.get("src_ip", "Missing")
        normalized_event["severity"] = event.get("alert_severity", "Missing")
        normalized_event["category"] = event.get("alert_category", "Missing")

        signature = event.get("alert_signature", "Missing")
        metadata = event.get("alert_metadata", "Missing")

        normalized_event["message"] = signature
        normalized_event["host"] = "Missing"

    return normalized_event

