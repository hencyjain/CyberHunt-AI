"""Bounded parsers for historical records and reproducible demo events."""
import csv
import io
import json
import random
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

FIELDS = """timestamp source_ip destination_ip source_port destination_port protocol
event_type action status severity username hostname bytes_sent bytes_received
packet_count duration message ground_truth_label ground_truth_incident_id""".split()
ALIASES = {
    "timestamp": ["time", "@timestamp", "date", "event_time"],
    "source_ip": ["src_ip", "source ip", "src"], "destination_ip": ["dst_ip", "destination ip", "dst"],
    "source_port": ["src_port", "source port"], "destination_port": ["dst_port", "destination port"],
    "ground_truth_label": ["label", "class"], "username": ["user"],
    "bytes_sent": ["bytes_out", "totlen fwd pkts"], "bytes_received": ["bytes_in", "totlen bwd pkts"],
}
SYSLOG = re.compile(r"^(?:<\d+>)?(?P<timestamp>\d{4}-\d\d-\d\dT\S+)\s+(?P<hostname>\S+)\s+(?P<message>.+)$")


def parse(name, content, max_rows=25000):
    extension = Path(name).suffix.lower()
    decoded = content.decode("utf-8-sig")
    if extension == ".csv":
        reader = csv.DictReader(io.StringIO(decoded))
        rows = []
        for row in reader:
            if None in row:
                raise ValueError("CSV row has more fields than its header")
            rows.append(row)
            if len(rows) > max_rows:
                raise ValueError("Row limit exceeded")
    elif extension == ".json":
        rows = json.loads(decoded)
        if isinstance(rows, dict):
            rows = rows.get("events", [rows])
    elif extension in {".jsonl", ".txt", ".log"}:
        rows = []
        for line in decoded.splitlines():
            if not line.strip():
                continue
            if extension == ".jsonl":
                try:
                    row = json.loads(line)
                except ValueError:
                    row = {"message": line, "_error": "Malformed JSON line"}
            else:
                match = SYSLOG.match(line)
                row = match.groupdict() if match else {"message": line, "_error": "Unrecognized syslog format"}
                if "Failed password" in line or "Accepted password" in line:
                    row.update(event_type="authentication", status="failed" if "Failed password" in line else "success")
                    auth = re.search(r" for (?:invalid user )?(\S+) from (\S+) port (\d+)", line)
                    if auth:
                        row.update(zip(("username", "source_ip", "source_port"), auth.groups()))
            rows.append(row)
            if len(rows) > max_rows:
                raise ValueError("Row limit exceeded")
    else:
        raise ValueError("Supported formats are CSV, JSON, JSONL, TXT and LOG")
    if not isinstance(rows, list) or not rows or len(rows) > max_rows:
        raise ValueError("Expected a nonempty dataset within the row limit")
    if any(not isinstance(r, dict) or len(r) > 100 or any(len(str(v)) > 8192 for v in r.values()) for r in rows):
        raise ValueError("Expected object rows with at most 100 columns and 8192 characters per field")
    return rows


def normalize(raw, mapping):
    row = {str(k).strip().lower(): v for k, v in raw.items()}
    result, errors = {}, [raw["_error"]] if "_error" in raw else []
    for field in FIELDS:
        keys = [mapping[field].lower()] if field in mapping else [field, *ALIASES.get(field, [])]
        value = next((row[k] for k in keys if k in row and row[k] not in (None, "")), None)
        try:
            if value is not None:
                if field == "timestamp":
                    dt = datetime.fromisoformat(str(value))
                    value = (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
                elif field.endswith("_ip"):
                    value = str(ip_address(value))
                elif field.endswith("_port") or field in {"bytes_sent", "bytes_received", "packet_count"}:
                    value = int(value)
                    if not 0 <= value <= (65535 if field.endswith("_port") else 2**53):
                        raise ValueError
                elif field == "duration":
                    value = float(value)
                    if not 0 <= value <= 2**53:
                        raise ValueError
                else:
                    value = str(value)
            elif field == "timestamp":
                errors.append("missing timestamp")
        except (ValueError, TypeError, OverflowError):
            errors.append(f"invalid {field}")
            value = None
        result[field] = value
    return {**result, "errors": errors}


def demo(count=10000, seed=42):
    randomizer = random.Random(seed)
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    for index in range(count):
        block, position = divmod(index, 100)
        incident = position < 8
        spike = position in {6, 7}
        auth = not spike and (incident or randomizer.random() < .3)
        failed = auth and (incident or randomizer.random() < .08)
        yield {
            "timestamp": (start + timedelta(hours=block, seconds=position * (5 if incident else 30))).isoformat(),
            "source_ip": f"192.0.2.{block % 100 + 1}" if incident else f"198.51.100.{randomizer.randint(1, 254)}",
            "destination_ip": "203.0.113.10", "destination_port": 22 if auth else 443,
            "protocol": "TCP", "event_type": "authentication" if auth else "network",
            "status": "failed" if failed else "success", "action": "deny" if failed else "allow",
            "severity": "high" if spike else ("medium" if failed else "low"),
            "username": f"demo-user-{block % 20}" if auth else None, "hostname": "demo-gateway",
            "bytes_sent": randomizer.randint(90000, 180000) if spike else randomizer.randint(30, 9000),
            "bytes_received": randomizer.randint(10, 2000), "packet_count": randomizer.randint(2, 12),
            "duration": round(randomizer.uniform(.1, 10), 3),
            "message": "Authentication rejected" if failed else "Historical connection recorded",
            "ground_truth_label": "unusual" if incident else "normal",
            "ground_truth_incident_id": f"synthetic-{block:04d}" if incident else None,
        }
