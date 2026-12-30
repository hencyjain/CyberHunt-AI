"""Verify the running services and public API schema."""
import os

import requests

api = os.getenv("API_URL", "http://127.0.0.1:8000")
ui = os.getenv("UI_URL", "http://127.0.0.1:8501")
for url in (f"{api}/health", f"{api}/openapi.json", f"{ui}/_stcore/health"):
    response = requests.get(url, timeout=10)
    response.raise_for_status()
    print(f"{response.status_code} {url}")
response = requests.get(f"{api}/api/logs/batches", timeout=10)
if response.status_code != 401:
    raise SystemExit("Unauthenticated request was not rejected")
print("401 unauthenticated logs request")
