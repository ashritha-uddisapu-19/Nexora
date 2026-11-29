
import json
from pathlib import Path

from alert_features import extract_alert_features


# Locate the project's normalized data file.
project_root = Path(__file__).resolve().parents[2]
data_file = project_root / "data" / "processed" / "normalized_data.json"

with open(data_file, "r", encoding="utf-8") as file:
    data = json.load(file)

# Combine alerts from all available sources.
alerts = []

for source_name, records in data.items():
    if isinstance(records, list):
        for record in records:
            alert = record.copy()
            alert.setdefault("event_type", source_name)
            alerts.append(alert)

# Extract the required features.
features = extract_alert_features(alerts)

print("TOTAL ALERTS:", len(features))
print("\nEXTRACTED ALERT FEATURES:\n")

for number, feature in enumerate(features, start=1):
    print(f"Alert {number}:")
    for key, value in feature.items():
        print(f"  {key}: {value}")
    print()
