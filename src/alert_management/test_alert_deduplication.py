
from alert_deduplication import remove_duplicate_alerts


# Sample alerts for testing
alerts = [
    {
        "source": "firewall",
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.20",
        "src_port": "51244",
        "dest_port": "22",
        "action": "BLOCK",
        "message": "TCP"
    },
    {
        "source": "firewall",
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.20",
        "src_port": "51244",
        "dest_port": "22",
        "action": "BLOCK",
        "message": "TCP"
    },
    {
        "source": "firewall",
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.20",
        "src_port": "51251",
        "dest_port": "22",
        "action": "BLOCK",
        "message": "TCP"
    }
]

unique_alerts, duplicate_alerts = remove_duplicate_alerts(alerts)

print("TOTAL ALERTS:", len(alerts))
print("UNIQUE ALERTS:", len(unique_alerts))
print("DUPLICATE ALERTS REMOVED:", len(duplicate_alerts))
