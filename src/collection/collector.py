import json

from src.pre_processing.normalizer import normalize_event

from src.collection.authentication import authentication_logs_collector
from src.collection.endpoint import endpoint_logs_collector
from src.collection.firewall import firewall_logs_collector
from src.collection.suricata import suricata_logs_collector

authentication = authentication_logs_collector("data/raw/authentication/auth_sample.log")
endpoint = endpoint_logs_collector("data/raw/endpoint/endpoint_sample.log")
firewall = firewall_logs_collector("data/raw/firewall/ufw_sample.log")
suricata = suricata_logs_collector("data/raw/suricata/eve_sample.jsonl")

collected_data = {
    "authentication" : authentication,
    "endpoint" : endpoint,
    "firewall" : firewall,
    "suricata" : suricata
}

normalized_data = {
    "authentication": [],
    "endpoint": [],
    "firewall": [],
    "suricata": []
}

for source, events in collected_data.items():
    for event in events:
        normalized_event = normalize_event(event, source)
        normalized_data[source].append(normalized_event)

with open("data/processed/normalized_data.json", "w") as file:
    json.dump(normalized_data, file, indent=4)

print("Authentication:", len(normalized_data["authentication"]))
print("Endpoint:", len(normalized_data["endpoint"]))
print("Firewall:", len(normalized_data["firewall"]))
print("Suricata:", len(normalized_data["suricata"]))
