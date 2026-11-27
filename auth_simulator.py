import os
import time
import random
from datetime import datetime

os.makedirs("logs", exist_ok=True)
LOG_FILE = "logs/auth.log"

IP_POOL = [
    "192.168.1.10", "192.168.1.15", "10.0.0.5", "172.16.5.20", 
    "203.0.113.5", "198.51.100.12", "185.190.140.22", "45.33.22.11"
]

USERS = ["root", "admin", "ubuntu", "guest", "user1", "dbadmin", "test"]

def generate_log_line():
    now = datetime.now().strftime("%b %d %H:%M:%S")
    hostname = "auth-srv"
    pid = random.randint(10000, 30000)
    
    # 85% normal success, 15% failed/attack logins
    rand = random.random()
    if rand < 0.85:
        # Success log
        user = random.choice(["ubuntu", "user1", "dbadmin"])
        ip = random.choice(IP_POOL[:4]) # Local subnet
        port = random.randint(30000, 65000)
        return f"{now} {hostname} sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2\n"
    elif rand < 0.98:
        # Single isolated failure
        user = random.choice(USERS)
        ip = random.choice(IP_POOL[4:]) # External IPs
        port = random.randint(30000, 65000)
        return f"{now} {hostname} sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2\n"
    else:
        # Brute Force attack burst simulation (returns a block of logs)
        ip = random.choice(IP_POOL[4:])
        user = "root"
        lines = []
        for _ in range(random.randint(5, 10)):
            pid_b = random.randint(10000, 30000)
            now_b = datetime.now().strftime("%b %d %H:%M:%S")
            lines.append(f"{now_b} {hostname} sshd[{pid_b}]: Failed password for {user} from {ip} port {random.randint(30000,65000)} ssh2\n")
        return "".join(lines)

def main():
    print("Starting Auth Log Simulator... writing to", LOG_FILE)
    while True:
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(generate_log_line())
                f.flush()
            # Auth events are slightly less frequent, sleep between 1.0 to 4.0 seconds
            time.sleep(random.uniform(1.0, 4.0))
        except KeyboardInterrupt:
            print("\nAuth Log Simulator stopped.")
            break

if __name__ == "__main__":
    main()
