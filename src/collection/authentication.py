def authentication_logs_collector(logs):

    with open(logs) as file:
        authentication_logs = []

        for line in file:
            line = line.strip()
            parts = line.split()

            authentication_log = {
                "timestamp" : "Missing",
                "host" : "Missing",
                "tag" : "Missing",
                "message" : "Missing"
            }

            authentication_log["timestamp"] = " ".join(parts[0:3])
            authentication_log["host"] = parts[3]

            for i in range(4, len(parts)):
                if parts[i].endswith(":"):
                    authentication_log["tag"] = parts[i].strip(":")
                    authentication_log["message"] = " ".join(parts[i+1:])
                    break

            authentication_logs.append(authentication_log)
    return authentication_logs
