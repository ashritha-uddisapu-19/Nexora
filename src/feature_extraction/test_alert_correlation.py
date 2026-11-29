
import json
from pathlib import Path

from alert_features import extract_alert_features
from alert_correlation import correlate_alerts


project_root = Path(__file__).resolve().parents[2]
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

features = extract_alert_features(alerts)
incidents, uncorrelated = correlate_alerts(features)

print("TOTAL ALERTS:", len(features))
print("TOTAL INCIDENTS:", len(incidents))
print("\nCORRELATED INCIDENTS:\n")

for incident in incidents:
    print("Incident ID:", incident["incident_id"])
    print("Source IP:", incident["source"])
    print("Number of alerts:", incident["alert_count"])
    print("-" * 35)
print("UNCORRELATED ALERTS:", len(uncorrelated))