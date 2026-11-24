def firewall_logs_collector(logs):

    with open(logs) as file:
        firewall_logs = []

        for lines in file:
            lines = lines.strip()

            if "[UFW" in lines:
                parts = lines.split()
                timestamp = " ".join(parts[0:3])

                firewall_log = {
                    "src_ip" : "Missing",
                    "dest_ip" : "Missing",
                    "src_port" : "Missing",
                    "dest_port" : "Missing",
                    "protocol" : "Missing",
                    "action" : "Missing",
                    "timestamp" : "Missing"
                }
        
                for part in parts:
                    if part.startswith("SRC="):
                        firewall_log["src_ip"] = part.split("=",1)[1]
                    if part.startswith("DST="):
                        firewall_log["dest_ip"] = part.split("=",1)[1]
                    if part.startswith("SPT="):
                        firewall_log["src_port"] = part.split("=",1)[1]
                    if part.startswith("DPT="):
                        firewall_log["dest_port"] = part.split("=",1)[1] 
                    if part.startswith("PROTO="):
                        firewall_log["protocol"] = part.split("=",1)[1]
                    if part.startswith("BLOCK"):
                        firewall_log["action"] = part.strip("]")

                firewall_log["timestamp"] = timestamp

                firewall_logs.append(firewall_log)
    
    return firewall_logs

