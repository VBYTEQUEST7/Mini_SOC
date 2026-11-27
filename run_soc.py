"""Unified Process Orchestrator for the Agentic AI Mini SIEM v3.0.
Starts all core services (Aggregator, Detection Engine, Agentic AI SOC Analyst, Dashboard)
and optional traffic simulators in one terminal, shutting them down cleanly on Ctrl+C.
"""
import argparse
import os
import subprocess
import sys
import threading
import time

from config import ABUSEIPDB_API_KEY, VT_API_KEY
from db_utils import init_db

CORE_SERVICES = [
    ("AGGREGATOR", [sys.executable, "-u", "log_aggregator.py"]),
    ("DETECTION ", [sys.executable, "-u", "detection_engine.py"]),
    ("AGENTIC-AI", [sys.executable, "-u", "llm_worker.py"]),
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
    parser = argparse.ArgumentParser(description="Start the Agentic AI Mini SIEM v3.0 stack.")
    parser.add_argument("--no-simulators", action="store_true", help="Run core SIEM + Agentic AI + Dashboard without simulators")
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

    ti_mode = "Live Hybrid API" if (VT_API_KEY or ABUSEIPDB_API_KEY) else "Offline Smart Simulation (Set .env for Live VT/AbuseIPDB)"
    processes: list[tuple[str, subprocess.Popen]] = []
    print("=" * 74)
    print(f" Starting Agentic AI Mini SIEM v3.0 ({len(services)} processes)")
    print(f" SOC Workbench URL : http://127.0.0.1:{args.port}")
    print(f" Local Ollama LLM  : {env.get('OLLAMA_MODEL', 'qwen2.5:1.5b')} (Run `python setup_ollama.py` to verify)")
    print(f" Threat Intel Mode : {ti_mode}")
    print(" Press Ctrl+C to stop all services cleanly.")
    print("=" * 74, flush=True)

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
