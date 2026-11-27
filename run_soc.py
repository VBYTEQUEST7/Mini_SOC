"""Unified Process Orchestrator for the 4-Layer AI Mini SIEM.
Starts all core services and simulators in one terminal and shuts them down cleanly on Ctrl+C.
"""
import argparse
import os
import subprocess
import sys
import threading
import time

from db_utils import init_db

CORE_SERVICES = [
    ("AGGREGATOR", [sys.executable, "-u", "log_aggregator.py"]),
    ("DETECTION ", [sys.executable, "-u", "detection_engine.py"]),
    ("AI-WORKER ", [sys.executable, "-u", "llm_worker.py"]),
    ("DASHBOARD ", [sys.executable, "-u", "dashboard.py"]),
]

SIMULATOR_SERVICES = [
    ("SIM-INTEL ", [sys.executable, "-u", "threat_intel.py"]),
    ("SIM-WEB   ", [sys.executable, "-u", "web_simulator.py"]),
    ("SIM-AUTH  ", [sys.executable, "-u", "auth_simulator.py"]),
    ("SIM-NET   ", [sys.executable, "-u", "network_simulator.py"]),
    ("SIM-ENDPT ", [sys.executable, "-u", "endpoint_simulator.py"]),
]


def stream_output(tag: str, pipe) -> None:
    try:
        for line in iter(pipe.readline, ""):
            if not line:
                break
            text = line.rstrip()
            if text:
                print(f"[{tag}] {text}", flush=True)
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Start the 4-Layer AI Mini SIEM stack.")
    parser.add_argument("--no-simulators", action="store_true", help="Run only core SIEM + Dashboard without log simulators")
    parser.add_argument("--model", default=None, help="Override Ollama model (e.g. qwen2.5:1.5b or qwen2.5:3b)")
    parser.add_argument("--port", type=int, default=5000, help="Dashboard HTTP port (default: 5000)")
    args = parser.parse_args()

    env = os.environ.copy()
    if args.model:
        env["OLLAMA_MODEL"] = args.model
    env["SOC_LANG"] = "en"
    env["DASHBOARD_PORT"] = str(args.port)

    init_db()

    services = list(CORE_SERVICES)
    if not args.no_simulators:
        services.extend(SIMULATOR_SERVICES)

    processes: list[tuple[str, subprocess.Popen]] = []
    print("=" * 68)
    print(f" Starting AI Mini SIEM v2.5 ({len(services)} processes)")
    print(f" Dashboard URL : http://127.0.0.1:{args.port}")
    print(f" Ollama Model  : {env.get('OLLAMA_MODEL', 'qwen2.5:1.5b')} | Language: English-Only")
    print(" Press Ctrl+C to stop all services cleanly.")
    print("=" * 68, flush=True)

    try:
        for tag, cmd in services:
            proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            processes.append((tag, proc))
            t = threading.Thread(target=stream_output, args=(tag, proc.stdout), daemon=True)
            t.start()
            time.sleep(0.15)

        while True:
            for tag, proc in processes:
                rc = proc.poll()
                if rc is not None:
                    print(f"[SUPERVISOR] Service {tag.strip()} exited with code {rc}", flush=True)
                    raise KeyboardInterrupt
            time.sleep(1.0)

    except KeyboardInterrupt:
        print("\n[SUPERVISOR] Stopping all Mini SIEM processes...", flush=True)
        for _, proc in processes:
            if proc.poll() is None:
                proc.terminate()
        deadline = time.time() + 4.0
        for _, proc in processes:
            remaining = max(0.1, deadline - time.time())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                proc.kill()
        print("[SUPERVISOR] All processes stopped cleanly.", flush=True)


if __name__ == "__main__":
    main()
