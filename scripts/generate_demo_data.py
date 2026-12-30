"""Write reproducible synthetic demonstration fixtures."""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from backend.ingest import demo


def generate(directory: Path, count: int):
    directory.mkdir(parents=True, exist_ok=True)
    records = list(demo(count))
    with (directory / "demo_security_logs.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=records[0].keys())
        writer.writeheader()
        writer.writerows(records)
    groups = defaultdict(list)
    for index, event in enumerate(records, start=1):
        if event["ground_truth_incident_id"]:
            groups[event["ground_truth_incident_id"]].append(index)
    for name, data in (
        ("demo_security_logs", records),
        ("demo_incidents", groups),
        ("dataset_metadata", {"synthetic": True, "seed": 42, "rows": count,
                              "incident_count": len(groups), "incident_reference": "one-based source row index"}),
    ):
        (directory / f"{name}.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("data/sample"))
    parser.add_argument("--count", type=int, choices=range(1, 10001), default=10000, metavar="1–10000")
    args = parser.parse_args()
    generate(args.output, args.count)
