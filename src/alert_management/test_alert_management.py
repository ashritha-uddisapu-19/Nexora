
import json
import sys
from pathlib import Path

# Locate the project folders
project_root = Path(__file__).resolve().parents[2]
feature_folder = project_root / "src" / "feature_extraction"

# Allow Python to import your teammates' feature extraction modules
sys.path.insert(0, str(feature_folder))

from alert_features import extract_alert_features
from alert_correlation import correlate_alerts
from alert_deduplication import remove_duplicate_alerts
from alert_severity import classify_severity

import alert_severity
print("SEVERITY FILE LOADED FROM:", alert_severity.__file__)

import inspect

print("\nACTUAL FUNCTION LOADED BY PYTHON:")
print(inspect.getsource(alert_severity.classify_severity))

# Load the actual project data
data_file = project_root / "data" / "processed" / "normalized_data.json"

with open(data_file, "r", encoding="utf-8") as file:
    data = json.load(file)

alerts = []

for source_name, records in data.items():
    if isinstance(records, list):
        for record in records:
            alert = record.copy()
            alert.setdefault("event_type", source_name)
            alerts.append(alert)


# Objective 3: Remove duplicate alerts
unique_alerts, duplicate_alerts = remove_duplicate_alerts(alerts)


# Objective 4: Classify severity
severity_counts = {
    "High": 0,
    "Medium": 0,
    "Low": 0,
    "Unknown": 0
}

for alert in unique_alerts:
    level, reason = classify_severity(alert)
    alert["classified_severity"] = level
    alert["severity_reason"] = reason
    severity_counts[level] += 1

print("\nINDIVIDUAL ALERT CLASSIFICATION")

for alert in unique_alerts:
    level = alert.get("classified_severity", "Unknown")
    reason = alert.get("severity_reason", "")

    print("\nEvent:", alert.get("event_type"))
    print("Message:", alert.get("message"))
    print("Severity:", level)
    print("Reason:", reason)


# Extract features and correlate alerts
features = extract_alert_features(unique_alerts)
incidents, uncorrelated = correlate_alerts(features)


# Display final results
print("========== NEXORA ALERT MANAGEMENT ==========")

print("\nOBJECTIVE 3: DUPLICATE REMOVAL")
print("Total alerts:", len(alerts))
print("Unique alerts:", len(unique_alerts))
print("Duplicate alerts removed:", len(duplicate_alerts))

print("\nOBJECTIVE 4: SEVERITY CLASSIFICATION")
for level, count in severity_counts.items():
    print(f"{level} alerts: {count}")

print("\nALERT CORRELATION")
print("Total incidents:", len(incidents))
print("Uncorrelated alerts:", len(uncorrelated))

print("\n========== INTEGRATION COMPLETE ==========")
