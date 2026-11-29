
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

TOTAL_RECORDS = 50000

SOURCES = [
    "authentication",
    "endpoint",
    "firewall",
    "suricata"
]

HOSTS = [
    "workstation-01",
    "web-server-01",
    "db-server-01",
    "linux-vm-01",
    "gateway-01"
]

PORTS = [22, 53, 80, 443, 445, 8080, 3389, 5432]

SIGNATURES = [
    "ET SCAN Potential SSH Scan",
    "ET POLICY Suspicious User-Agent",
    "ET WEB_SERVER Possible SQL Injection Attempt",
    "ET POLICY DNS Query to Newly Observed Domain",
    "ET INFO Possible Data Transfer"
]

CATEGORIES = [
    "Attempted Information Leak",
    "Potentially Bad Traffic",
    "Misc activity",
    "Attempted Administrator Privilege Gain"
]


def generate_ip():
    return (
        f"10.{random.randint(10, 30)}."
        f"{random.randint(0, 20)}."
        f"{random.randint(2, 250)}"
    )


def generate_timestamp():
    start = datetime(2026, 11, 1)

    return (
        start + timedelta(
            seconds=random.randint(0, 30 * 24 * 3600)
        )
    ).strftime("%Y-%m-%dT%H:%M:%S")


def generate_record(source):

    src_ip = generate_ip()
    dest_ip = generate_ip()
    host = random.choice(HOSTS)

    record = {
        "timestamp": generate_timestamp(),
        "source": source,
        "host": host,
        "event_type": "unknown",
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "src_port": random.choice(PORTS),
        "dest_port": random.choice(PORTS),
        "severity": "Missing",
        "category": "Missing",
        "action": "Missing",
        "message": "Synthetic load-test record"
    }

    if source == "authentication":

        outcome = random.choice([
            "accepted",
            "failed",
            "session opened"
        ])

        record.update({
            "event_type": random.choice([
                "login_success",
                "login_failure",
                "sudo_session"
            ]),
            "src_ip": (
                src_ip if random.random() < 0.45
                else "Missing"
            ),
            "severity": (
                random.choice(["1", "2", "3"])
                if random.random() < 0.12
                else "Missing"
            ),
            "category": "Authentication",
            "action": (
                "SUCCESS" if outcome == "accepted"
                else "FAILURE"
            ),
            "message": (
                f"Synthetic authentication {outcome} "
                f"from {src_ip}"
            )
        })

    elif source == "endpoint":

        record.update({
            "event_type": random.choice([
                "process",
                "file",
                "system",
                "network"
            ]),
            "severity": (
                random.choice(["1", "2", "3"])
                if random.random() < 0.06
                else "Missing"
            ),
            "category": random.choice([
                "Process Activity",
                "System Event",
                "File Activity"
            ]),
            "message": (
                f"{host}: "
                f"{random.choice([
                    'process started',
                    'service state changed',
                    'file accessed',
                    'network connection observed'
                ])}"
            )
        })

    elif source == "firewall":

        action = random.choices(
            ["BLOCK", "ALLOW"],
            weights=[68, 32]
        )[0]

        record.update({
            "event_type": "firewall",
            "severity": "2" if action == "BLOCK" else "Missing",
            "category": "Firewall",
            "action": action,
            "message": (
                f"{action} {src_ip} -> {dest_ip}"
            )
        })

    elif source == "suricata":

        signature = random.choice(SIGNATURES)

        record.update({
            "event_type": "alert",
            "severity": str(random.choice([1, 2, 3])),
            "category": random.choice(CATEGORIES),
            "action": "allowed",
            "message": (
                f"{signature}; "
                f"src_ip={src_ip}; dst_ip={dest_ip}"
            )
        })

    return record


def generate_dataset():

    dataset = {
        "authentication": [],
        "endpoint": [],
        "firewall": [],
        "suricata": []
    }

    weights = [18, 48, 18, 16]

    for i in range(TOTAL_RECORDS):

        source = random.choices(
            SOURCES,
            weights=weights,
            k=1
        )[0]

        dataset[source].append(
            generate_record(source)
        )

        if (i + 1) % 10000 == 0:
            print(f"Generated {i + 1:,} records")

    return dataset


if __name__ == "__main__":

    output_path = Path(
        "data/processed/load_test_normalized_data.json"
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    data = generate_dataset()

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)

    print("\nLoad-test dataset generated!")

    for source, records in data.items():
        print(f"{source}: {len(records):,}")

    print(f"\nTotal records: {sum(len(v) for v in data.values()):,}")
    print(f"Saved to: {output_path}")
