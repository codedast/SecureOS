"""Send a coding task to the vibi model (streaming, with retries) and print the reply.

Usage: python tools/ask.py prompt.txt
"""
import json
import pathlib
import sys
import time
import urllib.request

root = pathlib.Path(__file__).resolve().parent.parent
env = dict(l.split("=", 1) for l in (root / ".env").read_text().splitlines() if "=" in l)
prompt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
body = {
    "model": env.get("VIBI_MODEL", "gpt-6.2-sol"),
    "stream": True,
    "messages": [
        {"role": "system", "content": "You are an expert Rust OS kernel developer. You have NO tool access: never describe plans or say you will inspect or run anything. Output only the requested files, each in a fenced block preceded by a line 'FILE: <path>'. Be correct, minimal and security-conscious; document every unsafe block."},
        {"role": "user", "content": prompt},
    ],
}
# Optional: ASK_EFFORT=low|medium|high (long answers time out at the proxy when
# the model reasons too long before streaming any text).
import os
if os.environ.get("ASK_EFFORT"):
    body["reasoning_effort"] = os.environ["ASK_EFFORT"]
req = urllib.request.Request(
    "https://api.vibi.top/v1/chat/completions",
    json.dumps(body).encode(),
    {"Content-Type": "application/json", "Authorization": "Bearer " + env["VIBI_API_KEY"]},
)

for attempt in range(5):
    parts = []
    finished = None
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            for raw in r:
                line = raw.decode("utf-8").strip()
                if not line.startswith("data:") or line == "data: [DONE]":
                    continue
                for ch in json.loads(line[5:]).get("choices", []):
                    parts.append((ch.get("delta") or {}).get("content") or "")
                    finished = ch.get("finish_reason") or finished
        # A stream that ends without finish_reason was cut off mid-answer.
        if finished == "stop":
            break
        print(f"attempt {attempt + 1}: incomplete answer (finish_reason={finished}, {len(''.join(parts))} chars)", file=sys.stderr)
        if finished == "length":
            break  # the model hit its output limit: retrying gives the same result
        time.sleep(10)
        continue
    except Exception as e:
        print(f"attempt {attempt + 1} failed: {e}", file=sys.stderr)
        time.sleep(10)
else:
    sys.exit("all attempts failed")

sys.stdout.reconfigure(encoding="utf-8")
sys.stdout.write("".join(parts) + "\n")
