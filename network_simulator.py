import os
import time
import random
from datetime import datetime

os.makedirs("logs", exist_ok=True)
LOG_FILE = "logs/network.log"

IP_POOL_INTERNAL = ["192.168.1.10", "192.168.1.15", "10.0.0.5", "172.16.5.20"]
IP_POOL_EXTERNAL = ["203.0.113.5", "198.51.100.12", "185.190.140.22", "45.33.22.11", "8.8.8.8", "1.1.1.1"]

def generate_log_line():
    now = datetime.now().isoformat()
    rand = random.random()
    
    if rand < 0.85:
        # Normal internal-to-external web or DNS traffic
        src = random.choice(IP_POOL_INTERNAL)
        dst = random.choice(IP_POOL_EXTERNAL)
        sport = random.randint(49152, 65535)
        dport = random.choice([80, 443, 53])
        proto = "TCP" if dport != 53 else "UDP"
        bytes_tx = random.randint(100, 20000)
        bytes_rx = random.randint(500, 500000)
        action = "ALLOW"
        return f"{now}\t{src}\t{sport}\t{dst}\t{dport}\t{proto}\t{bytes_tx}\t{bytes_rx}\t{action}\n"
    
    elif rand < 0.92:
        # Port scan simulation from an external IP scanning internal host
        src = random.choice(IP_POOL_EXTERNAL)
        dst = random.choice(IP_POOL_INTERNAL)
        sport = random.randint(30000, 50000)
        scan_ports = [21, 22, 23, 25, 80, 110, 139, 443, 445, 1433, 3306, 3389, 8080]
        lines = []
        for port in scan_ports:
            now_p = datetime.now().isoformat()
            action = "DENY" if port not in [80, 443] else "ALLOW"
            lines.append(f"{now_p}\t{src}\t{sport}\t{dst}\t{port}\tTCP\t0\t0\t{action}\n")
        return "".join(lines)
        
    elif rand < 0.97:
        # C2 Beaconing simulation (frequent communication)
        src = random.choice(IP_POOL_INTERNAL)
        dst = "203.0.113.5"  # Mock C2 server
        sport = 49221
        dport = 443
        proto = "TCP"
        bytes_tx = 120  # Constant small bytes
        bytes_rx = 240
        action = "ALLOW"
        return f"{now}\t{src}\t{sport}\t{dst}\t{dport}\t{proto}\t{bytes_tx}\t{bytes_rx}\t{action}\n"
        
    else:
        # Data Exfiltration simulation (massive transmit size)
        src = random.choice(IP_POOL_INTERNAL)
        dst = "198.51.100.12"
        sport = random.randint(49152, 65535)
        dport = 22 # SCP or SFTP
        proto = "TCP"
        bytes_tx = random.randint(50000000, 250000000) # 50MB to 250MB
        bytes_rx = random.randint(1000, 5000)
        action = "ALLOW"
        return f"{now}\t{src}\t{sport}\t{dst}\t{dport}\t{proto}\t{bytes_tx}\t{bytes_rx}\t{action}\n"

def main():
    print("Starting Network Log Simulator... writing to", LOG_FILE)
    while True:
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(generate_log_line())
                f.flush()
            time.sleep(random.uniform(0.5, 2.0))
        except KeyboardInterrupt:
            print("\nNetwork Log Simulator stopped.")
            break

if __name__ == "__main__":
    main()
