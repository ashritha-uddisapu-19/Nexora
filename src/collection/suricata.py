import json

def suricata_logs_collector(log):
    with open(log) as file:
        alert_records = []

        for line in file:
            data = line.strip()
            if "\x00" in data:
                continue
            try:
                data = json.loads(data)
            except json.JSONDecodeError as e:
                print(f"Error Occurred: ",e)
                continue
            if data["event_type"] == "alert":
                if not data.get("alert"):
                    continue
                else:
                    alert_data = data["alert"]
                alert_record = {
                    "src_ip" : data["src_ip"] if data.get("src_ip") else "Missing",
                    "alert_signature" : alert_data["signature"] if "signature" in alert_data else "Missing",
                    "alert_severity" : alert_data["severity"] if "severity" in alert_data else "Missing",
                    "alert_category" : alert_data["category"] if "category" in alert_data else "Missing",
                    "alert_metadata" : alert_data["metadata"] if "metadata" in alert_data else "Missing"
                }
                alert_records.append(alert_record)

    return alert_records 
