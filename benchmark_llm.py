
import json
import time
import requests

URL = "http://localhost:11434/api/generate"
MODELS = ["deepseek-r1:1.5b", "qwen2.5:1.5b"]

PROMPT = """
You are a SOC Analyst. Analyze this simulated log:
15 failed SSH logins from 185.190.140.22
targeting root within 60 seconds.

Return ONLY JSON:
{
  "attack_type": "string",
  "severity": "low|medium|high|critical",
  "mitre": "string",
  "explanation": "short string"
}
Do not invent additional evidence.
"""

for model in MODELS:
    print(f"\nTesting: {model}")
    start = time.perf_counter()

    try:
        r = requests.post(
            URL,
            json={
                "model": model,
                "prompt": PROMPT,
                "stream": False,
                "format": "json",
                "keep_alive": "5m",
                "options": {
                    "num_ctx": 2048,
                    "num_predict": 256,
                    "temperature": 0.1
                }
            },
            timeout=(5, 120)
        )
        r.raise_for_status()
        data = r.json()
        elapsed = time.perf_counter() - start

        output = json.loads(data["response"])
        fields = {"attack_type", "severity", "mitre", "explanation"}
        valid = fields.issubset(output)

        print("Wall time:", round(elapsed, 2), "s")
        print("Output tokens:", data.get("eval_count"))
        print("Load time:", round(data.get("load_duration", 0) / 1e9, 2), "s")
        print("JSON fields valid:", valid)
        print(json.dumps(output, indent=2, ensure_ascii=False))

    except Exception as e:
        print("ERROR:", e)
