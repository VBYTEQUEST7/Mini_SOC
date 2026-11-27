import os
import time
import random
from datetime import datetime

# Ensure logs directory exists
os.makedirs("logs", exist_ok=True)
LOG_FILE = "logs/web.log"

IP_POOL = [
    "192.168.1.10", "192.168.1.15", "10.0.0.5", "172.16.5.20", 
    "203.0.113.5", "198.51.100.12", "185.190.140.22", "45.33.22.11"
]

NORMAL_PATHS = [
    "/index.html", "/about.html", "/contact.php", "/assets/logo.png", 
    "/blog/post-1", "/shop/items", "/api/v1/status", "/favicon.ico"
]

ATTACK_PATHS = [
    "/product.php?id=1%20union%20select%20null,username,password%20from%20users",
    "/admin/login.php?user='or%201=1--",
    "/view_file.php?file=../../../../etc/passwd",
    "/scripts/..%5c..%5c..%5c..%5cwindows%5csystem32%5ccmd.exe",
    "/api/users?search=sys.user_tables"
]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
    "sqlmap/1.8.2#stable (https://sqlmap.org)",
    "Nikto/2.1.6"
]

def generate_log_line():
    ip = random.choice(IP_POOL)
    now = datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
    
    # 90% normal traffic, 10% attack patterns
    is_attack = random.random() < 0.10
    if is_attack:
        path = random.choice(ATTACK_PATHS)
        method = "GET"
        status = 200 if "product" in path else 403
        ua = random.choice(USER_AGENTS[3:])  # Use scanner user agents for attacks
    else:
        path = random.choice(NORMAL_PATHS)
        method = "POST" if "login" in path or "api" in path and random.random() > 0.5 else "GET"
        status = random.choice([200, 200, 200, 302, 404])
        ua = random.choice(USER_AGENTS[:3])

    bytes_sent = random.randint(100, 5000)
    log_line = f'{ip} - - [{now}] "{method} {path} HTTP/1.1" {status} {bytes_sent} "{ua}"\n'
    return log_line

def main():
    print("Starting Web Log Simulator... writing to", LOG_FILE)
    while True:
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(generate_log_line())
                f.flush()
            # Sleep between 0.5 to 2.5 seconds
            time.sleep(random.uniform(0.5, 2.5))
        except KeyboardInterrupt:
            print("\nWeb Log Simulator stopped.")
            break

if __name__ == "__main__":
    main()
