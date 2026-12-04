import argparse
import os
import random
import time
from datetime import datetime

from ecs_logger import append_ecs_event, build_auth_ecs

os.makedirs("logs", exist_ok=True)
LOG_FILE = "logs/auth.log"

IP_POOL = [
    "192.168.1.10", "192.168.1.15", "10.0.0.5", "172.16.5.20",
    "203.0.113.5", "198.51.100.12", "185.190.140.22", "45.33.22.11",
]

USERS = ["root", "admin", "ubuntu", "guest", "user1", "dbadmin", "test"]


def emit_once() -> None:
    now = datetime.now().strftime("%b %d %H:%M:%S")
    hostname = "auth-srv"
    pid = random.randint(10000, 30000)
    rand = random.random()

    records: list[tuple[str, str, int, str, bool, int]] = []
    if rand < 0.82:
        user = random.choice(["ubuntu", "user1", "dbadmin"])
        ip = random.choice(IP_POOL[:4])
        port = random.randint(30000, 65000)
        line = f"{now} {hostname} sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2\n"
        records.append((line, ip, port, user, True, pid))
    elif rand < 0.94:
        user = random.choice(USERS)
        ip = random.choice(IP_POOL[4:])
        port = random.randint(30000, 65000)
        line = f"{now} {hostname} sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2\n"
        records.append((line, ip, port, user, False, pid))
    else:
        ip = random.choice(IP_POOL[4:])
        user = "root"
        for _ in range(random.randint(6, 10)):
            pid_b = random.randint(10000, 30000)
            port_b = random.randint(30000, 65000)
            now_b = datetime.now().strftime("%b %d %H:%M:%S")
            line = f"{now_b} {hostname} sshd[{pid_b}]: Failed password for {user} from {ip} port {port_b} ssh2\n"
            records.append((line, ip, port_b, user, False, pid_b))

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        for line, ip, port, user, accepted, p in records:
            f.write(line)
            append_ecs_event(
                "auth_ecs",
                build_auth_ecs(
                    src_ip=ip,
                    src_port=port,
                    user_name=user,
                    accepted=accepted,
                    pid=p,
                    raw_message=line,
                    host_name=hostname,
                ),
            )
        f.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--burst", type=int, default=0, help="Generate N batches immediately and exit")
    args = parser.parse_args()

    if args.burst > 0:
        for _ in range(args.burst):
            emit_once()
        print(f"[Auth Simulator] Generated {args.burst} raw + ECS auth batches.")
        return

    print("Starting Auth Log Simulator (Raw + ECS NDJSON)... writing to", LOG_FILE)
    while True:
        try:
            emit_once()
            time.sleep(random.uniform(1.0, 4.0))
        except KeyboardInterrupt:
            print("\nAuth Log Simulator stopped.")
            break


if __name__ == "__main__":
    main()
