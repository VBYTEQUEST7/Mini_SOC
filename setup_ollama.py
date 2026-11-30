"""Ollama & Local LLM Setup, Health Verification, and Readiness Benchmark Utility."""
import argparse
import json
import sys
import time
import requests

from config import OLLAMA_MODEL, OLLAMA_NUM_CTX, OLLAMA_PULL_URL, OLLAMA_TAGS_URL, OLLAMA_URL


def check_ollama_daemon() -> tuple[bool, list[str]]:
    try:
        r = requests.get(OLLAMA_TAGS_URL, timeout=3)
        r.raise_for_status()
        models = [m.get("name", "") for m in r.json().get("models", [])]
        return True, models
    except Exception:
        return False, []


def pull_model(model_name: str) -> bool:
    print(f"[Setup] Pulling model '{model_name}' via Ollama API (this may take a few minutes)...")
    try:
        with requests.post(OLLAMA_PULL_URL, json={"name": model_name, "stream": True}, stream=True, timeout=600) as r:
            r.raise_for_status()
            last_status = ""
            for line in r.iter_lines():
                if not line:
                    continue
                msg = json.loads(line.decode("utf-8"))
                status = msg.get("status", "")
                if status != last_status:
                    print(f"  -> {status}", flush=True)
                    last_status = status
        return True
    except Exception as e:
        print(f"[Setup] Pull failed: {e}")
        return False


def verify_inference(model_name: str) -> bool:
    print(f"[Setup] Running English JSON SOC readiness probe on '{model_name}'...")
    t0 = time.perf_counter()
    try:
        r = requests.post(
            OLLAMA_URL,
            json={
                "model": model_name,
                "system": "You are a SOC Analyst. Respond strictly in English JSON only.",
                "prompt": 'Analyze: 10 failed SSH root logins from 185.190.140.22. Return JSON: {"verdict": "string", "tactic": "string"}',
                "stream": False,
                "format": "json",
                "options": {"num_ctx": OLLAMA_NUM_CTX, "num_predict": 80, "temperature": 0.0},
            },
            timeout=(5, 60),
        )
        r.raise_for_status()
        elapsed = time.perf_counter() - t0
        parsed = json.loads(r.json().get("response", "{}"))
        print(f"[Setup] Probe succeeded in {elapsed:.2f}s -> {json.dumps(parsed)}")
        return True
    except Exception as e:
        print(f"[Setup] Inference probe failed: {e}")
        return False


def main():
    parser = argparse.ArgumentParser(description="Verify & setup Ollama local LLM for the Agentic SOC Analyst.")
    parser.add_argument("--model", default=OLLAMA_MODEL, help=f"Target Ollama model (default: {OLLAMA_MODEL})")
    parser.add_argument("--auto-pull", action="store_true", help="Automatically pull the model if missing")
    args = parser.parse_args()

    print("=" * 64)
    print(" Agentic AI Mini SIEM v3.0 — Ollama & Local LLM Setup Checker")
    print("=" * 64)

    online, models = check_ollama_daemon()
    if not online:
        print("[ERROR] Ollama service is NOT reachable at http://127.0.0.1:11434")
        print("  1. Download & install Ollama from: https://ollama.com")
        print("  2. Start the server in a terminal: ollama serve")
        print(f"  3. Pull the recommended lightweight model: ollama pull {args.model}")
        sys.exit(1)

    print(f"[OK] Ollama daemon is online. Installed models: {', '.join(models) or 'None'}")

    if args.model not in models:
        print(f"[WARN] Model '{args.model}' is not pulled yet.")
        if args.auto_pull:
            if not pull_model(args.model):
                sys.exit(1)
        else:
            print(f"  Run `ollama pull {args.model}` or re-run with `--auto-pull`.")
            sys.exit(1)

    if not verify_inference(args.model):
        sys.exit(1)

    print("[READY] Local LLM is verified and ready for the Agentic AI SOC Analyst!")


if __name__ == "__main__":
    main()
