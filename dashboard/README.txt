NEXORA DASHBOARD STARTER
========================

Copy the dashboard/ folder into your Nexora project root.

Expected project data:
  data/processed/normalized_data.json

Optional teammate modules:
  src/feature_extraction/alert_features.py
  src/feature_extraction/alert_correlation.py

Run from the Nexora project root:
  python -m pip install -r requirements.txt
  python dashboard/app.py

Open:
  http://127.0.0.1:5000

Notes:
- Dashboard reads but does not modify normalized_data.json.
- Severity values are displayed as stored; no Critical/High/Medium/Low remapping is invented.
- Correlation uses the supplied source-IP grouping function. A shared IP group is not proof of one confirmed attack.
- The app removes the normalized `source` category field before feature extraction because the teammate's feature extractor also treats `source` as a possible source IP. It leaves `src_ip` available.
- Chart.js and web fonts are loaded from CDNs, so browser internet access is required for those assets.
