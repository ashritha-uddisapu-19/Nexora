
import json
import sys
from pathlib import Path
from collections import Counter
from datetime import datetime

from flask import Flask, jsonify, render_template


# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

DATA_CANDIDATES = [
    ROOT / "data" / "processed" / "load_test_normalized_data.json",
    ROOT / "data" / "processed" / "normalized_data.json",
    ROOT / "data" / "processed" / "sample_normalized_data.json"
]

app = Flask(
    __name__,
    template_folder="templates",
    static_folder="static"
)


# ==================================================
# 2. LOAD NORMALIZED DATA
# ==================================================

def load_events():

    data_path = next(
        (path for path in DATA_CANDIDATES if path.exists()),
        None
    )

    if data_path is None:
        raise FileNotFoundError(
            "No normalized JSON dataset found."
        )

    with data_path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    events = []

    if isinstance(data, list):

        events = [
            item for item in data
            if isinstance(item, dict)
        ]

    elif isinstance(data, dict):

        for source_name, records in data.items():

            if not isinstance(records, list):
                continue

            for record in records:

                if isinstance(record, dict):

                    event = dict(record)

                    event.setdefault("source", source_name)

                    events.append(event)

    return events, str(data_path.relative_to(ROOT))


# ==================================================
# 3. HELPER FUNCTIONS
# ==================================================

def safe_value(value, fallback="Unknown"):

    if value is None:
        return fallback

    result = str(value).strip()

    if result.lower() in ("", "missing", "none", "null"):
        return fallback

    return result


def parse_timestamp(value):

    if not isinstance(value, str):
        return None

    if value.lower() in ("", "missing", "unknown"):
        return None

    try:

        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        # Convert timezone-aware timestamps to naive values
        # for consistent sorting.

        if parsed.tzinfo is not None:
            parsed = parsed.replace(tzinfo=None)

        return parsed

    except ValueError:
        pass

    try:

        return datetime.strptime(
            value,
            "%b %d %H:%M:%S"
        ).replace(year=datetime.now().year)

    except ValueError:
        return None


# ==================================================
# 4. DASHBOARD DATA PROCESSING
# ==================================================

def build_dashboard_payload():

    events, data_file = load_events()

    # ------------------------------------------------
    # SOURCE DISTRIBUTION
    # ------------------------------------------------

    source_counts = Counter(
        safe_value(event.get("source"))
        for event in events
    )

    # ------------------------------------------------
    # ALERT EVENTS
    # ------------------------------------------------

    alert_events = [
        event for event in events
        if (
            safe_value(
                event.get("event_type"), ""
            ).lower() == "alert"
            or
            safe_value(
                event.get("source"), ""
            ).lower() == "suricata"
        )
    ]

    # ------------------------------------------------
    # BLOCKED EVENTS
    # ------------------------------------------------

    blocked_events = [
        event for event in events
        if "block" in safe_value(
            event.get("action"), ""
        ).lower()
    ]

    # ------------------------------------------------
    # SEVERITY DISTRIBUTION
    # ------------------------------------------------

    severity_counts = Counter(
        safe_value(event.get("severity"))
        for event in alert_events
        if safe_value(event.get("severity")) != "Unknown"
    )

    # ------------------------------------------------
    # EVENT TIMELINE
    # ------------------------------------------------

    hourly_counts = Counter()

    for event in events:

        timestamp = parse_timestamp(
            event.get("timestamp")
        )

        if timestamp:

            hourly_counts[
                timestamp.strftime("%b %d %H:00")
            ] += 1

    # ------------------------------------------------
    # TOP SOURCE IP ADDRESSES
    # ------------------------------------------------

    source_ips = Counter(
        safe_value(event.get("src_ip"))
        for event in events
        if safe_value(event.get("src_ip")) != "Unknown"
    )

    # ------------------------------------------------
    # FIREWALL ACTIONS
    # ------------------------------------------------

    action_counts = Counter(
        safe_value(event.get("action"))
        for event in events
        if safe_value(event.get("action")) != "Unknown"
    )

    # ------------------------------------------------
    # FEATURE EXTRACTION AND CORRELATION
    # ------------------------------------------------

    incidents = []
    uncorrelated_count = 0

    feature_status = "Feature extraction unavailable"

    try:

        from src.feature_extraction.alert_features import (
            extract_alert_features
        )

        from src.feature_extraction.alert_correlation import (
            correlate_alerts
        )

        feature_inputs = []

        for event in events:

            feature_event = dict(event)

            # The normalized "source" field identifies the
            # log source, not the source IP.
            # The feature extractor also accepts "source"
            # as a possible IP field, so remove the ambiguity.

            feature_event.pop("source", None)

            feature_inputs.append(feature_event)

        extracted_features = extract_alert_features(
            feature_inputs
        )

        incidents, uncorrelated = correlate_alerts(
            extracted_features
        )

        uncorrelated_count = len(uncorrelated)

        feature_status = (
            "Feature extraction and correlation loaded"
        )

    except Exception as error:

        feature_status = (
            f"Optional analytics unavailable: "
            f"{type(error).__name__}"
        )

    # ------------------------------------------------
    # RECENT EVENTS
    # ------------------------------------------------

    sorted_events = sorted(
        events,
        key=lambda event: (
            parse_timestamp(event.get("timestamp"))
            or datetime.min
        ),
        reverse=True
    )

    recent_events = []

    for event in sorted_events[:15]:

        recent_events.append({

            "timestamp": safe_value(
                event.get("timestamp")
            ),

            "source": safe_value(
                event.get("source")
            ),

            "event_type": safe_value(
                event.get("event_type")
            ),

            "src_ip": safe_value(
                event.get("src_ip")
            ),

            "severity": safe_value(
                event.get("severity")
            ),

            "message": safe_value(
                event.get("message")
                or event.get("category"),
                "No message available"
            )

        })

    # ------------------------------------------------
    # FINAL RESPONSE
    # IMPORTANT: These keys match dashboard.js
    # ------------------------------------------------

    return {

        "total": len(events),

        "alerts": len(alert_events),

        "blocked": len(blocked_events),

        "source_count": len(source_counts),

        "source_labels": list(source_counts.keys()),

        "source_values": list(source_counts.values()),

        "severity_labels": list(severity_counts.keys()),

        "severity_values": list(severity_counts.values()),

        "time_labels": list(hourly_counts.keys()),

        "time_values": list(hourly_counts.values()),

        "ip_labels": [
            item[0]
            for item in source_ips.most_common(8)
        ],

        "ip_values": [
            item[1]
            for item in source_ips.most_common(8)
        ],

        "action_labels": list(action_counts.keys()),

        "action_values": list(action_counts.values()),

        "incidents": incidents[:10],

        "uncorrelated": uncorrelated_count,

        "recent": recent_events,

        "data_file": data_file,

        "feature_status": feature_status

    }


# ==================================================
# 5. FLASK ROUTES
# ==================================================

@app.route("/")
def index():

    return render_template("index.html")


@app.route("/api/dashboard")
def dashboard_api():

    try:

        return jsonify(
            build_dashboard_payload()
        )

    except Exception as error:

        app.logger.exception("Dashboard data loading failed")

        return jsonify({
            "error": str(error)
        }), 500


# ==================================================
# 6. RUN APPLICATION
# ==================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
