import os
import time
import json
import random
from datetime import datetime

os.makedirs("logs", exist_ok=True)
INTEL_FILE = "logs/intel.json"

# Base set of Indicators of Compromise (IOCs)
base_iocs = {
    "malicious_ips": [
        "185.190.140.22",  # Brute force source / scanner
        "203.0.113.5",     # C2 beacon server
        "198.51.100.12"    # Data exfil target
    ],
    "malicious_domains": [
        "c2-server.net",
        "attacker-c2.org",
        "malware-download-site.com"
    ]
}

def write_intel_file(iocs):
    try:
        with open(INTEL_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "last_updated": datetime.now().isoformat(),
                "iocs": iocs
            }, f, indent=4)
    except Exception as e:
        print(f"Error writing to intel.json: {e}")

def main():
    print("Starting Threat Intel Feed Simulator... writing to", INTEL_FILE)
    
    # Initialize intel file
    current_iocs = base_iocs.copy()
    write_intel_file(current_iocs)
    
    # Counter for adding dynamic IPs
    count = 1
    
    while True:
        try:
            time.sleep(30) # Check/Update feed every 30 seconds
            
            # Occasionally add a mock newly discovered malicious IP to simulate live threat feeds
            if random.random() < 0.3:
                new_ip = f"198.51.100.{random.randint(20, 200)}"
                if new_ip not in current_iocs["malicious_ips"]:
                    current_iocs["malicious_ips"].append(new_ip)
                    print(f"[{datetime.now().strftime('%T')}] Added new IOC: {new_ip}")
                    write_intel_file(current_iocs)
                    
        except KeyboardInterrupt:
            print("\nThreat Intel Feed Simulator stopped.")
            break

if __name__ == "__main__":
    main()
