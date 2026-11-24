def endpoint_logs_collector(logs):

    with open(logs, encoding="utf-8") as file:

        endpoint_logs = []

        for line in file:
            line = line.strip()
            parts = line.split()

            endpoint_log = {
                "timestamp" : "Missing",
                "host" : "Missing",
                "tag" : "Missing",
                "message" : "Missing"
            }

            endpoint_log["timestamp"] = " ".join(parts[0:3])
            endpoint_log["host"] = parts[3]
            endpoint_log["tag"] = parts[4]
            endpoint_log["message"] = " ".join(parts[5:])
            endpoint_logs.append(endpoint_log)

    return endpoint_logs

