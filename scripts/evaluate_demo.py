"""Generate the submission benchmark from the reproducible synthetic fixture."""
import json
from pathlib import Path

from backend.benchmark import compare, pdf_report
from backend.ingest import demo, normalize


if __name__ == "__main__":
    events = [normalize(record, {}) | {"id": index} for index, record in enumerate(demo(), 1)]
    result = compare(events)
    directory = Path("docs/evaluation")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "CyberHunt-AI-Model-Evaluation.pdf").write_bytes(pdf_report(result))
    (directory / "benchmark.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("Wrote the benchmark evidence to docs/evaluation.")
