import argparse
import os
import random
import time
from datetime import datetime

from ecs_logger import append_ecs_event, build_network_ecs

os.makedirs("logs", exist_ok=True)
LOG_FILE = "logs/network.log"

IP_POOL_INTERNAL = ["192.168.1.10", "192.168.1.15", "10.0.0.5", "172.16.5.20"]
IP_POOL_EXTERNAL = ["203.0.113.5", "198.51.100.12", "185.190.140.22", "45.33.22.11", "8.8.8.8", "1.1.1.1"]


def emit_once() -> None:
    now = datetime.now().isoformat()
    rand = random.random()
    flows: list[tuple[str, int, str, int, str, int, int, str, str]] = []

    if rand < 0.82:
        src = random.choice(IP_POOL_INTERNAL)
        dst = random.choice(IP_POOL_EXTERNAL)
        sport = random.randint(49152, 65535)
        dport = random.choice([80, 443, 53])
        proto = "TCP" if dport != 53 else "UDP"
        tx = random.randint(100, 20000)
        rx = random.randint(500, 500000)
        action = "ALLOW"
        line = f"{now}\t{src}\t{sport}\t{dst}\t{dport}\t{proto}\t{tx}\t{rx}\t{action}\n"
        flows.append((src, sport, dst, dport, proto, tx, rx, action, line))
    elif rand < 0.90:
        src = random.choice(IP_POOL_EXTERNAL[:4])
        dst = random.choice(IP_POOL_INTERNAL)
        sport = random.randint(30000, 50000)
        scan_ports = [21, 22, 23, 25, 80, 110, 139, 443, 445, 1433, 3306, 3389, 8080]
        for port in scan_ports:
            now_p = datetime.now().isoformat()
            action = "DENY" if port not in [80, 443] else "ALLOW"
            line = f"{now_p}\t{src}\t{sport}\t{dst}\t{port}\tTCP\t0\t0\t{action}\n"
            flows.append((src, sport, dst, port, "TCP", 0, 0, action, line))
    elif rand < 0.96:
        src = random.choice(IP_POOL_INTERNAL)
        dst = "203.0.113.5"
        sport = 49221
        dport = 443
        line = f"{now}\t{src}\t{sport}\t{dst}\t{dport}\tTCP\t120\t240\tALLOW\n"
        flows.append((src, sport, dst, dport, "TCP", 120, 240, "ALLOW", line))
    else:
        src = random.choice(IP_POOL_INTERNAL)
        dst = "198.51.100.12"
        sport = random.randint(49152, 65535)
        tx = random.randint(50000000, 250000000)
        rx = random.randint(1000, 5000)
        line = f"{now}\t{src}\t{sport}\t{dst}\t22\tTCP\t{tx}\t{rx}\tALLOW\n"
        flows.append((src, sport, dst, 22, "TCP", tx, rx, "ALLOW", line))

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        for src, sport, dst, dport, proto, tx, rx, action, line in flows:
            f.write(line)
            append_ecs_event(
                "network_ecs",
                build_network_ecs(
                    src_ip=src,
                    src_port=sport,
                    dst_ip=dst,
                    dst_port=dport,
                    proto=proto,
                    bytes_tx=tx,
                    bytes_rx=rx,
                    action=action,
                    raw_message=line,
                ),
            )
        f.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--burst", type=int, default=0, help="Generate N flow batches immediately and exit")
    args = parser.parse_args()

    if args.burst > 0:
        for _ in range(args.burst):
            emit_once()
        print(f"[Network Simulator] Generated {args.burst} raw + ECS network flow batches.")
        return

    print("Starting Network Log Simulator (Raw + ECS NDJSON)... writing to", LOG_FILE)
    while True:
        try:
            emit_once()
            time.sleep(random.uniform(0.5, 2.0))
        except KeyboardInterrupt:
            print("\nNetwork Log Simulator stopped.")
            break


if __name__ == "__main__":
    main()
