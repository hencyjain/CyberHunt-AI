"""CPU analytics over normalized historical evidence."""
from collections import Counter, defaultdict, deque
from datetime import datetime
from itertools import groupby
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN, KMeans
from sklearn.compose import ColumnTransformer
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,
                             davies_bouldin_score, f1_score, precision_score, recall_score,
                             roc_auc_score, silhouette_score, roc_curve, precision_recall_curve)
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier
from threadpoolctl import threadpool_limits

NUMERIC = ["bytes_sent", "bytes_received", "packet_count", "duration", "destination_port", "hour", "day_of_week"]
CATEGORICAL = ["event_type", "protocol", "action", "status", "severity"]


def frame(events):
    df = pd.DataFrame(events)
    for key in NUMERIC[:-2]:
        df[key] = np.log1p(pd.to_numeric(df[key], errors="coerce").fillna(0))
    timestamps = pd.to_datetime(df["timestamp"], utc=True, errors="coerce", format="mixed").dt
    df["hour"] = timestamps.hour.fillna(-1)
    df["day_of_week"] = timestamps.dayofweek.fillna(-1)
    for key in CATEGORICAL:
        df[key] = df[key].fillna("unknown")
    df["message"] = df["message"].fillna("").map(lambda message: "event " + message)
    return df


HISTORY_FIELDS = ["source_events_previous_10m", "source_mean_bytes_previous_10m",
                  "source_category_previous_10m"]


def event_features(events):
    features = frame(events)[NUMERIC + CATEGORICAL].to_dict("records")
    by_source = defaultdict(list)
    for event, feature in zip(events, features):
        feature.update({"event_id": event["id"], **dict.fromkeys(HISTORY_FIELDS)})
        if event["source_ip"] and event["timestamp"]:
            timestamp = datetime.fromisoformat(event["timestamp"]).timestamp()
            by_source[event["source_ip"]].append((timestamp, event, feature))
    for entries in by_source.values():
        window = deque()
        category_counts = Counter()
        byte_sum = byte_count = 0
        entries.sort(key=lambda row: row[0])
        for stamp, batch in groupby(entries, key=lambda row: row[0]):
            while window and window[0][0] < stamp - 600:
                _, category, size = window.popleft()
                category_counts[category] -= 1
                if size is not None:
                    byte_sum -= size
                    byte_count -= 1
            entries_at_stamp = list(batch)
            for _, event, feature in entries_at_stamp:
                feature["source_events_previous_10m"] = len(window)
                feature["source_mean_bytes_previous_10m"] = byte_sum / byte_count if byte_count else None
                feature["source_category_previous_10m"] = category_counts[event["event_type"]]
            for _, event, _ in entries_at_stamp:
                size = event["bytes_sent"]
                category = event["event_type"]
                window.append((stamp, category, size))
                category_counts[category] += 1
                if size is not None:
                    byte_sum += size
                    byte_count += 1
    return features


def processor(use_text=True, excluded=None):
    transformers = [("numeric", StandardScaler(), NUMERIC),
                    ("categorical", OneHotEncoder(handle_unknown="infrequent_if_exist", max_categories=32), [field for field in CATEGORICAL if field != excluded])]
    if use_text:
        transformers.append(("text", TfidfVectorizer(max_features=300, ngram_range=(1, 2)), "message"))
    return ColumnTransformer(transformers)


def evaluation_split(events, label="ground_truth_label"):
    df = frame(events)
    df = df[df[label].notna()].copy()
    y = df[label].astype(str)
    if y.nunique() > 50:
        raise ValueError("Training supports at most 50 classes")
    if y.empty or y.value_counts().min() < 5 or y.nunique() < 2:
        raise ValueError("Training requires at least two classes with five labeled events per class")
    if df["ground_truth_incident_id"].notna().any() and df["timestamp"].notna().all():
        df = df.sort_values("timestamp")
        start = pd.to_datetime(df["timestamp"], utc=True, format="mixed")
        hours = start.dt.floor("h")
        unique_hours = hours.unique()
        if len(unique_hours) < 5:
            raise ValueError("Chronological evaluation requires at least five distinct hours")
        train_set = df[hours < unique_hours[int(.6 * len(unique_hours))]]
        valid_set = df[(hours >= unique_hours[int(.6 * len(unique_hours))]) &
                       (hours < unique_hours[int(.8 * len(unique_hours))])]
        test_set = df[hours >= unique_hours[int(.8 * len(unique_hours))]]
        incident_sets = [set(part["ground_truth_incident_id"].dropna()) for part in (train_set, valid_set, test_set)]
        if any(incident_sets[i] & incident_sets[j] for i, j in ((0, 1), (0, 2), (1, 2))):
            raise ValueError("An incident crosses chronological split boundaries")
        split = "chronological hours"
    else:
        train_set, holdout = train_test_split(df, test_size=max(y.nunique() * 2, int(.4 * len(df))), stratify=y, random_state=42)
        valid_set, test_set = train_test_split(holdout, test_size=.5, stratify=holdout[label], random_state=42)
        split = "stratified random"
    if any(set(part[label]) != set(y) for part in (train_set, valid_set, test_set)):
        raise ValueError("Each split must contain all classes")
    return train_set, valid_set, test_set, split


def train(events, algorithm, label="ground_truth_label"):
    estimators = {
        "logistic": lambda: LogisticRegression(max_iter=500, class_weight="balanced"),
        "tree": lambda: DecisionTreeClassifier(max_depth=10, random_state=42, class_weight="balanced"),
        "forest": lambda: RandomForestClassifier(n_estimators=80, random_state=42, class_weight="balanced"),
    }
    if algorithm == "xgboost":
        from sklearn.preprocessing import LabelEncoder
        from xgboost import XGBClassifier
        estimator = XGBClassifier(n_estimators=80, max_depth=5, n_jobs=2, random_state=42)
        encoder = LabelEncoder()
    else:
        estimator = estimators[algorithm]()
        encoder = None
    train_set, valid_set, test_set, split = evaluation_split(events, label)
    pipe = make_pipeline(processor(excluded=label), estimator)
    clock = perf_counter()
    target = train_set[label].astype(str)
    with threadpool_limits(limits=2):
        pipe.fit(train_set, encoder.fit_transform(target) if encoder else target)
    fit = perf_counter() - clock
    clock = perf_counter()
    probabilities = pipe.predict_proba(test_set)
    classes = encoder.classes_ if encoder else pipe.classes_
    predicted = classes[probabilities.argmax(axis=1)]
    inference = perf_counter() - clock
    actual = test_set[label].astype(str)
    validation = classes[pipe.predict_proba(valid_set).argmax(axis=1)]
    metrics = dict(
        accuracy=accuracy_score(actual, predicted),
        macro_f1=f1_score(actual, predicted, average="macro"),
        weighted_f1=f1_score(actual, predicted, average="weighted"),
        precision=precision_score(actual, predicted, average="macro", zero_division=0),
        recall=recall_score(actual, predicted, average="macro", zero_division=0),
        validation_macro_f1=f1_score(valid_set[label].astype(str), validation, average="macro"),
        confusion_matrix=confusion_matrix(actual, predicted, labels=classes).tolist(),
        classes=classes.tolist(), split=split, train_rows=len(train_set),
        validation_rows=len(valid_set), test_rows=len(test_set), fit_seconds=fit,
        inference_seconds=inference,
    )
    if len(classes) == 2:
        binary = actual == classes[1]
        metrics.update(roc_auc=roc_auc_score(binary, probabilities[:, 1]),
                       average_precision=average_precision_score(binary, probabilities[:, 1]),
                       positive_class=str(classes[1]))
        false_positive, true_positive, _ = roc_curve(binary, probabilities[:, 1])
        precision, recall, _ = precision_recall_curve(binary, probabilities[:, 1])
        metrics["roc_curve"] = [{"false_positive_rate": float(x), "true_positive_rate": float(y)}
                                for x, y in zip(false_positive, true_positive)]
        metrics["precision_recall_curve"] = [{"recall": float(x), "precision": float(y)}
                                             for x, y in zip(recall, precision)]
    transform = pipe.steps[0][1]
    if isinstance(estimator, LogisticRegression) and len(classes) == 2:
        # Training-only reference in the transformed feature space.
        means = np.asarray(transform.transform(train_set).mean(axis=0)).ravel()
        metrics["linear_shap_reference"] = means.tolist()
    weights = getattr(estimator, "feature_importances_", None)
    if weights is None and hasattr(estimator, "coef_"):
        weights = np.abs(estimator.coef_).mean(axis=0)
    if weights is not None:
        order = np.argsort(weights)[-10:][::-1]
        names = transform.get_feature_names_out()
        metrics["global_importance"] = [{"feature": str(names[i]), "weight": float(weights[i])} for i in order]
    return (pipe, classes), metrics


def predict(events, artifact):
    pipe, classes = artifact
    probabilities = pipe.predict_proba(frame(events))
    return [{"event_id": e["id"], "label": str(classes[p.argmax()]), "confidence": float(p.max()),
             "probabilities": dict(zip(classes.tolist(), p.tolist()))}
            for e, p in zip(events, probabilities)]


def vectors(events):
    matrix = processor(use_text=False).fit_transform(frame(events))
    return matrix.toarray() if hasattr(matrix, "toarray") else matrix


@threadpool_limits.wrap(limits=2)
def cluster(events, algorithm="kmeans", k=3, eps=1.2, min_samples=5):
    if len(events) < 3 or (algorithm == "kmeans" and not 2 <= k < len(events)):
        raise ValueError("Clustering requires at least three events and 2 ≤ k < event count")
    if algorithm == "dbscan" and len(events) > 10000:
        raise ValueError("DBSCAN is limited to 10,000 events. Select a smaller batch or use K-Means.")
    x = vectors(events)
    if algorithm == "kmeans" and len(np.unique(x, axis=0)) < k:
        raise ValueError("Fewer distinct feature vectors than requested clusters")
    model = KMeans(k, n_init=10, random_state=42) if algorithm == "kmeans" else DBSCAN(eps=eps, min_samples=min_samples)
    labels = model.fit_predict(x)
    xy = PCA(2, random_state=42).fit_transform(x) if np.any(np.var(x, axis=0)) else np.zeros((len(x), 2))
    keep = labels != -1
    metrics = {}
    if 1 < len(set(labels[keep])) < sum(keep):
        metrics = dict(silhouette=silhouette_score(x[keep], labels[keep], sample_size=1500, random_state=42),
                       davies_bouldin=davies_bouldin_score(x[keep], labels[keep]))
    return [{"event_id": e["id"], "cluster": int(label), "x": float(point[0]), "y": float(point[1])}
            for e, label, point in zip(events, labels, xy)], metrics


@threadpool_limits.wrap(limits=2)
def anomalies(events, algorithm="isolation", fraction=.08):
    if len(events) < 5:
        raise ValueError("Anomaly detection requires five events")
    x = vectors(events)
    if algorithm == "lof":
        order = np.random.default_rng(42).permutation(len(x))
        blocks = np.array_split(order, 2)
        scores = np.zeros(len(x))
        flags = np.zeros(len(x), dtype=bool)
        for reference, unseen in (blocks, blocks[::-1]):
            model = LocalOutlierFactor(n_neighbors=min(20, len(reference)-1), novelty=True, contamination=fraction).fit(x[reference])
            scores[unseen] = -model.score_samples(x[unseen])
            flags[unseen] = model.predict(x[unseen]) == -1
    else:
        model = IsolationForest(contamination=fraction, random_state=42).fit(x)
        scores = -model.score_samples(x)
        flags = model.predict(x) == -1
    rows = [{"event_id": e["id"], "score": float(score), "flagged": bool(flag), "algorithm": algorithm}
            for e, score, flag in zip(events, scores, flags)]
    return sorted(rows, key=lambda row: row["score"], reverse=True)


def temporal(events, period="hour"):
    rows = [(e["timestamp"], int(e["event_type"] == "authentication" and e["status"] == "failed"))
            for e in events if e["timestamp"]]
    if not rows:
        return []
    timestamps = pd.to_datetime([row[0] for row in rows], format="mixed", utc=True)
    frame = pd.DataFrame({"failed_authentication": [row[1] for row in rows], "count": 1}, index=timestamps)
    frequency = {"hour": "h", "day": "D", "week": "W-MON", "month": "MS"}[period]
    # Group only observed intervals so missing log coverage is not construed as zero activity.
    series = frame.groupby(pd.Grouper(freq=frequency)).sum()
    series = series[series["count"] > 0]
    counts = series["count"]
    baseline = counts.shift(1).rolling(7, min_periods=3)
    series["rolling_average"] = baseline.mean().fillna(0)
    series["spike"] = (counts > baseline.mean() + 2 * baseline.std()).fillna(False)
    return [{"hour": index.isoformat(), **row} for index, row in series.to_dict("index").items()]


def correlate(events, window_minutes=10, entity="source_ip"):
    entities = defaultdict(list)
    for e in events:
        if e[entity] and e["timestamp"]:
            entities[e[entity]].append(e)
    groups = []
    for source, records in entities.items():
        records.sort(key=lambda e: e["timestamp"])
        current = []
        for record in records:
            timestamp = datetime.fromisoformat(record["timestamp"])
            if current and (timestamp - datetime.fromisoformat(current[0]["timestamp"])).total_seconds() > window_minutes * 60:
                append_group(groups, current, entity, source)
                current = []
            current.append(record)
        append_group(groups, current, entity, source)
    return groups


def append_group(groups, records, entity, source):
    failures = sum(e["status"] == "failed" for e in records)
    if failures >= 3:
        groups.append({"entity": entity, "entity_value": source, "source_ip": source if entity == "source_ip" else None, "start": records[0]["timestamp"],
                       "end": records[-1]["timestamp"], "event_ids": [e["id"] for e in records],
                       "failed_events": failures, "group_size": len(records), "failure_fraction": failures / len(records),
                       "rule": f"Shared {entity} with at least three observed failures",
                       "finding_type": "correlation"})


def pairwise_metrics(events, groups):
    from math import comb

    labels = {event["id"]: event["ground_truth_incident_id"] for event in events}
    expected = Counter(label for label in labels.values() if label)
    if not expected:
        return {}
    expected_pairs = sum(comb(size, 2) for size in expected.values())
    predicted_pairs = sum(comb(len(group["event_ids"]), 2) for group in groups)
    matched_pairs = 0
    for group in groups:
        matched = Counter(labels[event_id] for event_id in group["event_ids"] if labels[event_id])
        matched_pairs += sum(comb(size, 2) for size in matched.values())
    precision = matched_pairs / predicted_pairs if predicted_pairs else 0.
    recall = matched_pairs / expected_pairs if expected_pairs else 0.
    return {"pairwise_precision": precision, "pairwise_recall": recall,
            "pairwise_f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.}


def linear_contributions(record, artifact, label):
    pipe, classes = artifact
    transform, model = [step for _, step in pipe.steps]
    if not hasattr(model, "coef_"):
        return None
    index = classes.tolist().index(label)
    weights = model.coef_[index] if len(classes) > 2 else model.coef_[0] * (1 if index == 1 else -1)
    values = transform.transform(frame([record]))
    values = values.toarray()[0] if hasattr(values, "toarray") else values[0]
    contributions = weights * values
    names = transform.get_feature_names_out()
    order = np.argsort(np.abs(contributions))[::-1][:10]
    return [{"feature": names[index], "logit_contribution": float(contributions[index])}
            for index in order if contributions[index] != 0]



def linear_shap(record, artifact, label, reference):
    """Explain the binary linear logit using interventional Shapley values."""
    pipe, classes = artifact
    transform, model = [step for _, step in pipe.steps]
    values = transform.transform(frame([record]))
    values = values.toarray().ravel() if hasattr(values, "toarray") else values.ravel()
    means = np.asarray(reference, dtype=float)
    sign = 1 if label == classes[1] else -1
    weights = sign * model.coef_[0]
    baseline = float(sign * model.intercept_[0] + weights @ means)
    deltas = weights * (values - means)
    order = np.argsort(-np.abs(deltas), kind="stable")[:8]
    names = transform.get_feature_names_out()
    contributions = [{"feature": str(names[i]), "value": float(deltas[i])} for i in order]
    contributions.append({"feature": "Other features", "value": float(deltas.sum() - deltas[order].sum())})
    return {"label": str(label), "baseline_logit": baseline, "event_logit": baseline + float(deltas.sum()),
            "contributions": contributions}
