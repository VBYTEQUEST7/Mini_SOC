"""Benchmark local Ollama / IPEX-LLM GPU inference speed (Warmup + Hot GPU Throughput)."""
import json
import time
import requests

from config import OLLAMA_MODEL, OLLAMA_NUM_CTX, OLLAMA_TAGS_URL, OLLAMA_URL

PROMPT = """Analyze this simulated security log in English ONLY:
15 failed SSH logins from 185.190.140.22 targeting root within 60 seconds.

Return ONLY JSON:
{
  "attack_type": "string",
  "severity": "low|medium|high|critical",
  "mitre": "string",
  "explanation": "short string"
}
Do not invent additional evidence.
"""


def run_pass(model: str, label: str) -> None:
    print(f"\n=== {label}: {model} (num_ctx={OLLAMA_NUM_CTX}) ===")
    start = time.perf_counter()
    r = requests.post(
        OLLAMA_URL,
        json={
            "model": model,
            "system": "You are a SOC Analyst. Respond strictly in English JSON only.",
            "prompt": PROMPT,
            "stream": False,
            "format": "json",
            "keep_alive": "15m",
            "options": {
                "num_ctx": OLLAMA_NUM_CTX,
                "num_predict": 200,
                "temperature": 0.1,
            },
        },
        timeout=(5, 180),
    )
    r.raise_for_status()
    data = r.json()
    elapsed = time.perf_counter() - start

    eval_count = data.get("eval_count", 0)
    eval_dur_s = max(data.get("eval_duration", 1) / 1e9, 1e-6)
    prompt_dur_s = data.get("prompt_eval_duration", 0) / 1e9
    tok_per_sec = eval_count / eval_dur_s
    load_s = data.get("load_duration", 0) / 1e9

    output = json.loads(data["response"])
    fields = {"attack_type", "severity", "mitre", "explanation"}
    valid = fields.issubset(output)

    print(f"Wall time     : {elapsed:.2f} s (VRAM load: {load_s:.2f} s | Prompt eval: {prompt_dur_s:.2f} s)")
    print(f"Throughput    : {tok_per_sec:.1f} tokens/sec ({eval_count} output tokens)")
    print(f"JSON schema OK: {valid}")
    if "Hot" in label:
        print(json.dumps(output, indent=2))


def main():
    try:
        tags = requests.get(OLLAMA_TAGS_URL, timeout=3).json().get("models", [])
        installed = [m.get("name", "") for m in tags]
        print(f"Connected to Ollama daemon. Installed models: {installed}")
    except Exception as e:
        print(f"Cannot reach Ollama at {OLLAMA_TAGS_URL}: {e}")
        return

    target = OLLAMA_MODEL if OLLAMA_MODEL in installed else (installed[0] if installed else OLLAMA_MODEL)

    # Pass 1 compiles SYCL/GPU kernels & loads weights into Iris Xe memory
    run_pass(target, "Pass 1 [Cold Start / SYCL Kernel Warmup]")
    # Pass 2 measures true steady-state SIEM inference speed on hot GPU
    run_pass(target, "Pass 2 [Hot GPU Steady-State Speed]")


if __name__ == "__main__":
    main()
