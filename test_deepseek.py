
import requests
import json
import time

url = "http://localhost:11434/api/generate"

payload = {
    "model": "deepseek-r1:1.5b",
    "prompt": """
Analyze this security event:
15 failed SSH logins targeting root
from the same IP within 60 seconds.

Return a short JSON object with:
attack_type, severity, mitre, explanation.
Do not include unsupported claims.
""",
    "stream": False,
    "format": "json",
    "think": False,
    "options": {
        "num_ctx": 2048,
        "num_predict": 512,
        "temperature": 0.1
    }
}

start = time.perf_counter()

try:
    response = requests.post(
        url,
        json=payload,
        timeout=(5, 120)
    )
    response.raise_for_status()
    data = response.json()

    print("Time:", round(time.perf_counter() - start, 2))
    print("Tokens:", data.get("eval_count"))
    print("Done reason:", data.get("done_reason"))
    print("Thinking:", repr(data.get("thinking", ""))[:300])
    print("RAW RESPONSE:")
    print(data.get("response", ""))

    try:
        parsed = json.loads(data["response"])
        print("JSON VALID:", parsed)
    except json.JSONDecodeError as error:
        print("JSON ERROR:", error)

except Exception as error:
    print("REQUEST ERROR:", error)
