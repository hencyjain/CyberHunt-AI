"""Adapters for author-distributed historical dataset formats."""
import csv
import io
import re
from datetime import datetime, timezone

NSL_FIELDS = (
    "duration protocol service status src_bytes dst_bytes land wrong_fragment urgent hot "
    "failed_logins logged_in compromised root_shell su_attempted num_root file_creations shells access_files "
    "outbound_commands host_login guest_login count srv_count serror_rate srv_serror_rate rerror_rate "
    "srv_rerror_rate same_srv_rate diff_srv_rate srv_diff_host_rate dst_host_count dst_host_srv_count "
    "dst_host_same_srv_rate dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate "
    "dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate dst_host_srv_rerror_rate label difficulty"
).split()
STRUCTURED = {
    "cicids2017": {"flow duration": "duration", "total fwd packets": "packet_count",
                  "total length of fwd packets": "bytes_sent", "total length of bwd packets": "bytes_received"},
    "unsw_nb15": {"proto": "protocol", "sport": "source_port", "dsport": "destination_port",
                 "srcip": "source_ip", "dstip": "destination_ip", "sbytes": "bytes_sent",
                 "dbytes": "bytes_received", "dur": "duration", "state": "status", "spkts": "packet_count"},
    "hdfs": {"content": "message", "component": "event_type", "level": "severity"},
    "bgl": {"content": "message", "component": "event_type", "level": "severity", "node": "hostname"},
}


def headerless_nsl(content, max_rows):
    records = []
    for values in csv.reader(io.StringIO(content.decode("utf-8-sig"))):
        if len(values) != len(NSL_FIELDS) or any(len(value) > 8192 for value in values):
            raise ValueError("NSL-KDD expects its original 43-column KDDTrain+/KDDTest+ format")
        records.append(dict(zip(NSL_FIELDS, values)))
        if len(records) > max_rows:
            raise ValueError("Row limit exceeded")
    if not records:
        raise ValueError("Dataset is empty")
    return records


def adapt(raw, adapter):
    row = {str(key).lower().strip(): value for key, value in raw.items()}
    for source, target in STRUCTURED.get(adapter, {}).items():
        if row.get(source) not in (None, "") and row.get(target) in (None, ""):
            row[target] = row[source]
    if adapter == "cicids2017" and row.get("flow duration"):
        try:
            row["duration"] = float(row["flow duration"]) / 1_000_000
        except (ValueError, TypeError):
            pass
    if adapter == "nsl_kdd":
        row |= {"bytes_sent": row.get("src_bytes"), "bytes_received": row.get("dst_bytes")}
    if adapter == "unsw_nb15":
        if row.get("attack_cat"):
            row["ground_truth_label"] = row["attack_cat"]
        if row.get("stime"):
            try:
                row["timestamp"] = datetime.fromtimestamp(float(row["stime"]), timezone.utc).isoformat()
            except (ValueError, TypeError, OverflowError, OSError):
                row["timestamp"] = row["stime"]
    if adapter == "hdfs" and row.get("date") and row.get("time"):
        try:
            row["timestamp"] = datetime.strptime(f"{row['date']} {row['time']}", "%y%m%d %H%M%S").isoformat()
        except ValueError:
            pass
        block = re.search(r"\bblk_-?\d+\b", str(row.get("message", "")))
        if block:
            row["ground_truth_incident_id"] = block.group()
    if adapter == "bgl" and row.get("time"):
        try:
            row["timestamp"] = datetime.strptime(str(row["time"]), "%Y-%m-%d-%H.%M.%S.%f").isoformat()
        except ValueError:
            pass
    return row
