
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, request


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATASET_CANDIDATES = [
    BASE_DIR / "data/processed/load_test_normalized_data.json",
    BASE_DIR / "data/processed/normalized_data.json",
]

HOST = "127.0.0.1"
PORT = 5000

app = Flask(__name__)

DATA_CACHE = None
DATA_CACHE_PATH = None

SEVERITY_LEVELS = [
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
    "Unknown",
]

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


# ============================================================
# CORS
# ============================================================

@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "http://localhost:5173"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


# ============================================================
# SEVERITY NORMALIZATION
# ============================================================

def normalize_severity(value, source=None):
    """
    Normalize source-provided severity.

    Suricata:
        1 = High
        2 = Medium
        3 = Low

    Other sources:
        Only recognized textual severity values are mapped.
        Unknown numeric values are not guessed.
    """

    if value is None:
        return "Unknown"

    severity = str(value).strip().lower()

    if severity in ("", "missing", "none", "null", "nan"):
        return "Unknown"

    source = str(source or "").strip().lower()

    if source == "suricata":
        return {
            "1": "High",
            "2": "Medium",
            "3": "Low",
        }.get(severity, "Unknown")

    return {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "moderate": "Medium",
        "low": "Low",
        "info": "Informational",
        "informational": "Informational",
    }.get(severity, "Unknown")


# ============================================================
# IP ADDRESS EXTRACTION
# ============================================================

def extract_ip_from_message(message):
    """
    Extract the first IPv4-looking address from a message.
    """

    if not message:
        return None

    match = IP_PATTERN.search(str(message))

    return match.group(0) if match else None


def normalize_ip(value, message=""):
    """
    Preserve an available source IP.
    If missing, attempt extraction from the event message.
    """

    if value and str(value).strip().lower() not in (
        "", "missing", "none", "null", "unknown"
    ):
        return str(value)

    extracted = extract_ip_from_message(message)

    return extracted or "Unknown"


# ============================================================
# DATASET LOADING
# ============================================================

def find_dataset():

    for path in DATASET_CANDIDATES:
        if path.exists():
            return path

    raise FileNotFoundError(
        "No processed dataset found:\n"
        + "\n".join(str(path) for path in DATASET_CANDIDATES)
    )


def read_raw_records():

    dataset_path = find_dataset()

    with open(dataset_path, "r", encoding="utf-8") as file:
        raw_data = json.load(file)

    records = []

    if isinstance(raw_data, list):

        records = raw_data

    elif isinstance(raw_data, dict):

        for source_name, source_events in raw_data.items():

            if not isinstance(source_events, list):
                continue

            for event in source_events:

                if not isinstance(event, dict):
                    continue

                record = dict(event)

                record.setdefault("source", source_name)

                records.append(record)

    else:
        raise ValueError("Unsupported dataset format.")

    return records, dataset_path


# ============================================================
# EVENT PREPARATION
# ============================================================

def prepare_event(record, index):

    event = dict(record)

    event["id"] = str(
        event.get("id")
        or event.get("event_id")
        or f"NX-{index + 1:06d}"
    )

    event["source"] = str(
        event.get("source") or "unknown"
    ).strip().lower()

    event["host"] = event.get("host") or "Unknown"

    event["event_type"] = str(
        event.get("event_type")
        or event.get("type")
        or "unknown"
    ).strip().lower()

    event["timestamp"] = event.get("timestamp") or ""

    event["message"] = str(
        event.get("message") or ""
    )

    event["category"] = (
        event.get("category") or "Uncategorized"
    )

    event["action"] = str(
        event.get("action") or "Unknown"
    ).strip()

    event["src_ip"] = normalize_ip(
        event.get("src_ip"),
        event["message"]
    )

    event["dest_ip"] = normalize_ip(
        event.get("dest_ip")
    )

    event["original_severity"] = event.get("severity")

    event["source_severity"] = normalize_severity(
        event["original_severity"],
        event["source"]
    )

    event["severity"] = event["source_severity"]

    event["severity_origin"] = (
        "source"
        if event["severity"] != "Unknown"
        else "unknown"
    )

    event["severity_reason"] = (
        "Normalized from source-provided severity."
        if event["severity_origin"] == "source"
        else "Source severity was missing or unrecognized."
    )

    return event


# ============================================================
# RULE-BASED SEVERITY CLASSIFICATION
# ============================================================

def derive_severity(event, authentication_failure_count=0):
    """
    Derive severity only when source severity is unavailable.

    These are transparent rules, not ML predictions.
    """

    if event["source_severity"] != "Unknown":
        return (
            event["source_severity"],
            "source",
            "Normalized from source-provided severity."
        )

    source = event["source"]
    event_type = str(event["event_type"]).lower()
    action = str(event["action"]).lower()
    message = str(event["message"]).lower()

    # --------------------------------------------------------
    # AUTHENTICATION
    # --------------------------------------------------------

    if source == "authentication":

        failure_indicators = [
            "failure",
            "failed",
            "login_failure",
            "authentication_failure",
        ]

        success_indicators = [
            "success",
            "successful",
            "login_success",
        ]

        is_failure = (
            any(word in event_type for word in failure_indicators)
            or any(word in action for word in failure_indicators)
        )

        is_success = (
            any(word in event_type for word in success_indicators)
            or any(word in action for word in success_indicators)
        )

        if is_failure:

            if authentication_failure_count >= 5:
                return (
                    "High",
                    "rule_derived",
                    "At least 5 authentication failures observed "
                    "from this source IP in the loaded dataset."
                )

            return (
                "Medium",
                "rule_derived",
                "Authentication failure indicated by event type or action."
            )

        if is_success:

            return (
                "Informational",
                "rule_derived",
                "Authentication success indicated by event type or action."
            )

    # --------------------------------------------------------
    # FIREWALL
    # --------------------------------------------------------

    if source == "firewall":

        if action in ("block", "blocked", "deny", "denied", "drop"):

            return (
                "Medium",
                "rule_derived",
                "Firewall action indicates traffic was blocked or denied. "
                "This does not independently establish malicious activity."
            )

        if action in ("allow", "allowed", "accept", "accepted"):

            return (
                "Informational",
                "rule_derived",
                "Firewall action indicates traffic was allowed."
            )

    # --------------------------------------------------------
    # ENDPOINT
    # --------------------------------------------------------

    if source == "endpoint":

        strong_indicators = [
            "ransomware",
            "malware detected",
            "privilege escalation",
            "unauthorized access",
            "remote code execution",
            "credential theft",
        ]

        if any(word in message for word in strong_indicators):

            return (
                "High",
                "rule_derived",
                "Endpoint message contains a recognized high-risk indicator."
            )

        # Generic network, process, file and service events
        # are not automatically treated as threats.

    # --------------------------------------------------------
    # SURICATA FALLBACK
    # --------------------------------------------------------

    if source == "suricata":

        return (
            "Unknown",
            "unknown",
            "Suricata severity value was not recognized."
        )

    # --------------------------------------------------------
    # UNKNOWN
    # --------------------------------------------------------

    return (
        "Unknown",
        "unknown",
        "Insufficient evidence for a reliable severity classification."
    )


# ============================================================
# RISK SCORING
# ============================================================

def calculate_risk_score(event):

    severity_scores = {
        "Critical": 95,
        "High": 80,
        "Medium": 55,
        "Low": 25,
        "Informational": 10,
        "Unknown": 15,
    }

    score = severity_scores.get(
        event["severity"],
        15
    )

    reasons = [
        f"Severity contribution: {event['severity']}"
    ]

    action = str(event["action"]).lower()

    if action in ("block", "blocked", "deny", "denied", "drop"):

        score += 5
        reasons.append("Traffic was blocked or denied (+5).")

    if action in ("failure", "failed", "login_failure"):

        score += 10
        reasons.append("Failure action observed (+10).")

    if event["severity_origin"] == "unknown":

        reasons.append(
            "Severity is unknown; base score is a fallback, "
            "not a threat prediction."
        )

    return min(score, 100), reasons


def calculate_risk_level(score):

    if score >= 90:
        return "Critical"

    if score >= 70:
        return "High"

    if score >= 45:
        return "Medium"

    if score >= 20:
        return "Low"

    return "Informational"


# ============================================================
# ALERT CLASSIFICATION
# ============================================================

def is_alert(event):

    if "alert" in event["event_type"]:
        return True

    if event["severity"] in ("Critical", "High", "Medium"):
        return True

    action = str(event["action"]).lower()

    return action in (
        "blocked",
        "block",
        "denied",
        "deny",
        "failed",
        "failure",
    )


# ============================================================
# COMPLETE DATASET LOADING
# ============================================================

def load_dataset():

    global DATA_CACHE, DATA_CACHE_PATH

    if DATA_CACHE is not None:
        return DATA_CACHE

    raw_records, dataset_path = read_raw_records()

    events = [
        prepare_event(record, index)
        for index, record in enumerate(raw_records)
    ]

    # Count authentication failures by source IP.
    failure_counts = Counter()

    for event in events:

        if event["source"] != "authentication":
            continue

        event_type = str(event["event_type"]).lower()
        action = str(event["action"]).lower()

        is_failure = (
            "failure" in event_type
            or "failed" in event_type
            or "failure" in action
            or "failed" in action
        )

        if is_failure and event["src_ip"] != "Unknown":
            failure_counts[event["src_ip"]] += 1

    # Apply severity derivation and calculate risk.
    for event in events:

        count = failure_counts.get(
            event["src_ip"],
            0
        )

        severity, origin, reason = derive_severity(
            event,
            authentication_failure_count=count
        )

        event["severity"] = severity
        event["severity_origin"] = origin
        event["severity_reason"] = reason

        score, score_reasons = calculate_risk_score(event)

        event["risk_score"] = score
        event["risk_level"] = calculate_risk_level(score)
        event["risk_reasons"] = score_reasons

        event["is_alert"] = is_alert(event)

    DATA_CACHE = events
    DATA_CACHE_PATH = str(dataset_path)

    print(f"[NEXORA] Loaded {len(events):,} records.")

    print(
        "[NEXORA] Severity distribution:",
        dict(Counter(event["severity"] for event in events))
    )

    print(
        "[NEXORA] Classification origins:",
        dict(Counter(event["severity_origin"] for event in events))
    )

    return DATA_CACHE


# ============================================================
# FILTERING
# ============================================================

def filter_events(events):

    source = request.args.get("source")
    severity = request.args.get("severity")
    category = request.args.get("category")
    search = request.args.get("search")
    host = request.args.get("host")

    filtered = events

    if source and source.lower() != "all":

        filtered = [
            e for e in filtered
            if e["source"].lower() == source.lower()
        ]

    if severity and severity.lower() != "all":

        filtered = [
            e for e in filtered
            if e["severity"].lower() == severity.lower()
        ]

    if category and category.lower() != "all":

        filtered = [
            e for e in filtered
            if str(e["category"]).lower() == category.lower()
        ]

    if host and host.lower() != "all":

        filtered = [
            e for e in filtered
            if str(e["host"]).lower() == host.lower()
        ]

    if search:

        search = search.lower()

        filtered = [
            e for e in filtered
            if search in json.dumps(
                e,
                ensure_ascii=False
            ).lower()
        ]

    return filtered


# ============================================================
# PAGINATION
# ============================================================

def paginate(events):

    try:
        page = max(int(request.args.get("page", 1)), 1)
    except (TypeError, ValueError):
        page = 1

    try:
        limit = min(
            max(int(request.args.get("limit", 100)), 1),
            1000
        )
    except (TypeError, ValueError):
        limit = 100

    total = len(events)

    start = (page - 1) * limit

    return {
        "data": events[start:start + limit],
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total,
            "pages": (total + limit - 1) // limit,
        }
    }


# ============================================================
# OVERVIEW
# ============================================================

def build_overview(events):

    severity_counts = Counter(
        e["severity"] for e in events
    )

    source_counts = Counter(
        e["source"] for e in events
    )

    category_counts = Counter(
        e["category"] for e in events
    )

    action_counts = Counter(
        str(e["action"]).upper() for e in events
    )

    origin_counts = Counter(
        e["severity_origin"] for e in events
    )

    return {
        "total_events": len(events),

        "total_alerts": sum(
            1 for e in events if e["is_alert"]
        ),

        "critical_alerts": severity_counts["Critical"],
        "high_alerts": severity_counts["High"],
        "medium_alerts": severity_counts["Medium"],
        "low_alerts": severity_counts["Low"],
        "informational_events": severity_counts["Informational"],
        "unknown_severity": severity_counts["Unknown"],

        "blocked_events": sum(
            1 for e in events
            if str(e["action"]).lower() in (
                "block", "blocked", "deny", "denied", "drop"
            )
        ),

        "failed_events": sum(
            1 for e in events
            if str(e["action"]).lower() in (
                "failure", "failed", "login_failure"
            )
        ),

        "severity_distribution": [
            {
                "name": level,
                "value": severity_counts[level],
            }
            for level in SEVERITY_LEVELS
        ],

        "source_distribution": [
            {
                "name": name,
                "value": count,
            }
            for name, count in source_counts.items()
        ],

        "category_distribution": [
            {
                "name": name,
                "value": count,
            }
            for name, count in category_counts.most_common(10)
        ],

        "action_distribution": [
            {
                "name": name,
                "value": count,
            }
            for name, count in action_counts.most_common(10)
        ],

        "severity_coverage": {
            "source_classified": origin_counts["source"],
            "rule_derived": origin_counts["rule_derived"],
            "unknown": origin_counts["unknown"],
            "total": len(events),
        },
    }


# ============================================================
# EVENT TIMELINE
# ============================================================

def build_timeline(events):

    timeline = defaultdict(int)

    for event in events:

        timestamp = event.get("timestamp")

        if not timestamp:
            continue

        try:

            parsed = datetime.fromisoformat(
                str(timestamp).replace("Z", "+00:00")
            )

            label = parsed.strftime("%Y-%m-%d %H:00")

            timeline[label] += 1

        except (ValueError, TypeError):
            continue

    return [
        {
            "time": timestamp,
            "count": count,
        }
        for timestamp, count in sorted(timeline.items())[-24:]
    ]


# ============================================================
# INCIDENT GROUPING
# ============================================================

def build_incidents(events):

    grouped = defaultdict(list)

    for event in events:

        ip = event["src_ip"]

        if ip != "Unknown" and event["is_alert"]:
            grouped[ip].append(event)

    incidents = []

    for ip, source_events in grouped.items():

        if len(source_events) < 2:
            continue

        highest_event = max(
            source_events,
            key=lambda e: e["risk_score"]
        )

        timestamps = [
            str(e["timestamp"])
            for e in source_events
            if e["timestamp"]
        ]

        incidents.append({
            "id": f"INC-{len(incidents) + 1:04d}",
            "source_ip": ip,
            "event_count": len(source_events),
            "severity": highest_event["severity"],
            "risk_score": highest_event["risk_score"],
            "first_seen": min(timestamps) if timestamps else "",
            "last_seen": max(timestamps) if timestamps else "",
            "sources": list(set(
                e["source"] for e in source_events
            )),
            "status": "Candidate",
            "classification": "Heuristic grouping by source IP",
        })

    incidents.sort(
        key=lambda x: x["risk_score"],
        reverse=True
    )

    return incidents


# ============================================================
# ASSET INVENTORY
# ============================================================

def build_assets(events):

    grouped = defaultdict(list)

    for event in events:

        host = event["host"]

        if host != "Unknown":
            grouped[host].append(event)

    assets = []

    for host, host_events in grouped.items():

        assets.append({
            "id": f"AST-{len(assets) + 1:04d}",
            "hostname": host,
            "event_count": len(host_events),
            "sources": list(set(
                e["source"] for e in host_events
            )),
            "last_seen": max(
                (
                    str(e["timestamp"])
                    for e in host_events
                    if e["timestamp"]
                ),
                default=""
            ),
            "risk_score": max(
                e["risk_score"] for e in host_events
            ),
            "criticality": "Unassigned",
        })

    assets.sort(
        key=lambda x: x["risk_score"],
        reverse=True
    )

    return assets


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

def build_threat_intelligence(events):

    grouped = defaultdict(list)

    for event in events:

        ip = event["src_ip"]

        if ip != "Unknown":
            grouped[ip].append(event)

    indicators = []

    for ip, ip_events in grouped.items():

        indicators.append({
            "indicator": ip,
            "type": "IP Address",
            "event_count": len(ip_events),
            "risk_score": max(
                e["risk_score"] for e in ip_events
            ),
            "sources": list(set(
                e["source"] for e in ip_events
            )),
            "reputation": "Unverified",
            "classification": (
                "Observed in local telemetry. "
                "External reputation has not been checked."
            ),
        })

    indicators.sort(
        key=lambda x: x["risk_score"],
        reverse=True
    )

    return indicators


# ============================================================
# API ROUTES
# ============================================================

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "application": "Nexora",
        "description": "Intelligent SOC Alert Prioritization System",
        "status": "running",
        "api_health": "/api/health",
    })


@app.route("/api/health", methods=["GET"])
def health():

    events = load_dataset()

    return jsonify({
        "application": "Nexora",
        "status": "healthy",
        "dataset_loaded": True,
        "dataset_path": DATA_CACHE_PATH,
        "total_records": len(events),
    })


@app.route("/api/overview", methods=["GET"])
def overview():

    events = load_dataset()

    result = build_overview(events)

    result["event_timeline"] = build_timeline(events)

    result["top_source_ips"] = [
        {
            "ip": ip,
            "count": count,
        }
        for ip, count in Counter(
            e["src_ip"]
            for e in events
            if e["src_ip"] != "Unknown"
        ).most_common(10)
    ]

    result["recent_events"] = sorted(
        events,
        key=lambda e: str(e["timestamp"]),
        reverse=True
    )[:10]

    return jsonify(result)


@app.route("/api/events", methods=["GET"])
def get_events():

    events = filter_events(load_dataset())

    events.sort(
        key=lambda e: str(e["timestamp"]),
        reverse=True
    )

    return jsonify(paginate(events))


@app.route("/api/alerts", methods=["GET"])
def get_alerts():

    events = load_dataset()

    alerts = [
        e for e in events
        if e["is_alert"]
    ]

    alerts = filter_events(alerts)

    alerts.sort(
        key=lambda e: e["risk_score"],
        reverse=True
    )

    return jsonify(paginate(alerts))


@app.route("/api/incidents", methods=["GET"])
def get_incidents():

    incidents = build_incidents(load_dataset())

    return jsonify({
        "total": len(incidents),
        "incidents": incidents,
    })


@app.route("/api/analytics", methods=["GET"])
def analytics():

    events = load_dataset()

    result = build_overview(events)

    result["event_timeline"] = build_timeline(events)

    result["top_source_ips"] = [
        {
            "ip": ip,
            "count": count,
        }
        for ip, count in Counter(
            e["src_ip"]
            for e in events
            if e["src_ip"] != "Unknown"
        ).most_common(10)
    ]

    return jsonify(result)


@app.route("/api/assets", methods=["GET"])
def get_assets():

    assets = build_assets(load_dataset())

    return jsonify({
        "total": len(assets),
        "assets": assets,
    })


@app.route("/api/threat-intelligence", methods=["GET"])
def threat_intelligence():

    indicators = build_threat_intelligence(load_dataset())

    return jsonify({
        "total": len(indicators),
        "indicators": indicators,
    })


@app.route("/api/reports/summary", methods=["GET"])
def report_summary():

    events = load_dataset()

    return jsonify({
        "generated_at": datetime.now().isoformat(),
        "application": "Nexora",
        "dataset_records": len(events),
        "overview": build_overview(events),
        "incidents": len(build_incidents(events)),
        "assets": len(build_assets(events)),
        "threat_indicators": len(
            build_threat_intelligence(events)
        ),
    })


# ============================================================
# ERROR HANDLING
# ============================================================

@app.errorhandler(404)
def not_found(error):

    return jsonify({
        "error": "Endpoint not found",
        "status": 404,
    }), 404


@app.errorhandler(500)
def internal_error(error):

    return jsonify({
        "error": "Internal server error",
        "details": str(error),
    }), 500


# ============================================================
# START APPLICATION
# ============================================================

if __name__ == "__main__":

    print("=" * 55)
    print("             NEXORA SOC PLATFORM")
    print("=" * 55)

    try:

        events = load_dataset()

        print(f"Records loaded : {len(events):,}")
        print(f"Dataset        : {DATA_CACHE_PATH}")
        print(f"Server         : http://{HOST}:{PORT}")

        print("=" * 55)

        app.run(
            host=HOST,
            port=PORT,
            debug=True,
            use_reloader=False,
        )

    except Exception as error:

        print("[NEXORA ERROR]", error)
        raise
