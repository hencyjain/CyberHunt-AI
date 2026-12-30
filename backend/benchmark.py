"""Reproducible comparison on the labeled synthetic investigation scenario."""
from collections import Counter
from io import BytesIO
from xml.sax.saxutils import escape

import numpy as np
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from threadpoolctl import threadpool_limits

from . import analysis


@threadpool_limits.wrap(limits=2)
def compare(events):
    """Compare models within their respective tasks on the same demo corpus."""
    training, validation, test, split = analysis.evaluation_split(events)
    classes = []
    for algorithm, title in (("logistic", "Logistic Regression"), ("tree", "Decision Tree"), ("forest", "Random Forest")):
        _, metrics = analysis.train(events, algorithm)
        classes.append({"model": title, **{key: metrics[key] for key in
                        ("accuracy", "macro_f1", "weighted_f1", "roc_auc", "average_precision")}})

    clusters = []
    for algorithm, title in (("kmeans", "K-Means"), ("dbscan", "DBSCAN")):
        assignments, metrics = analysis.cluster(events, algorithm)
        counts = Counter(row["cluster"] for row in assignments)
        noise = counts.pop(-1, 0)
        clusters.append({"model": title, "clusters": len(counts), "noise_rate": noise / len(events),
                         "silhouette": metrics.get("silhouette"), "davies_bouldin": metrics.get("davies_bouldin")})

    preprocessor = analysis.processor(use_text=False).fit(training)
    x_train = preprocessor.transform(training)
    x_validation = preprocessor.transform(validation)
    x_test = preprocessor.transform(test)
    truth = test["ground_truth_label"].eq("unusual")
    anomalies = []
    for title, estimator in (
        ("Isolation Forest", IsolationForest(random_state=42)),
        ("Local Outlier Factor", LocalOutlierFactor(n_neighbors=20, novelty=True)),
    ):
        estimator.fit(x_train)
        validation_scores = -estimator.score_samples(x_validation)
        scores = -estimator.score_samples(x_test)
        cutoff = float(np.quantile(validation_scores, .92))
        flags = scores >= cutoff
        anomalies.append({"model": title, "roc_auc": roc_auc_score(truth, scores),
                          "average_precision": average_precision_score(truth, scores),
                          "precision": precision_score(truth, flags, zero_division=0),
                          "recall": recall_score(truth, flags, zero_division=0),
                          "f1": f1_score(truth, flags, zero_division=0),
                          "flag_rate": float(flags.mean())})

    groups = analysis.correlate(events)
    correlation = {"model": "Source + 10-minute window", "groups": len(groups),
                   **analysis.pairwise_metrics(events, groups)}
    notes = [
        f"Classification and anomaly detection use the same {split} split. Classification predicts the synthetic ground-truth label. Anomaly thresholds use the 92nd percentile of validation scores.",
        "Clustering is descriptive and uses the whole corpus. Silhouette and Davies-Bouldin exclude noise. Interpret scores alongside noise rate. A dash indicates an undefined metric.",
        "Correlation compares event pairs with synthetic incident IDs. Group membership supports analyst review. It does not establish attack attribution.",
        "Synthetic labels reflect the generator's scenarios. Scores do not establish performance on operational security data.",
    ]
    for label, rows, key in (("Classification", classes, "macro_f1"), ("Anomaly detection", anomalies, "average_precision")):
        best = sorted(rows, key=lambda row: row[key], reverse=True)
        if abs(best[0][key] - best[1][key]) < 1e-9:
            notes.append(f"{label} highest {key.replace('_', ' ')} was shared by " +
                         ", ".join(row["model"] for row in best if abs(row[key] - best[0][key]) < 1e-9) + ".")
        else:
            notes.append(f"{label} highest {key.replace('_', ' ')} was {best[0]['model']} ({best[0][key]:.3f}).")
    comparable = [row for row in clusters if row["silhouette"] is not None]
    if comparable:
        best = max(comparable, key=lambda row: row["silhouette"])
        notes.append(f"{best['model']} had the highest measured silhouette ({best['silhouette']:.3f}) "
                     f"with {best['noise_rate']:.1%} of records treated as noise.")
    return {"events": len(events), "training_rows": len(training), "validation_rows": len(validation),
            "test_rows": len(test), "classification": classes, "clustering": clusters,
            "anomaly_detection": anomalies, "correlation": [correlation], "notes": notes}


def pdf_report(result):
    """Render the benchmark evidence and interpretation for submission."""
    stream = BytesIO()
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(stream, title="CyberHunt AI | Model Evaluation",
                                 author="CyberHunt AI", leftMargin=36, rightMargin=36,
                                 topMargin=36, bottomMargin=36)
    sections = [Paragraph("CyberHunt AI", styles["Title"]),
                Paragraph("Model Evaluation and Event Correlation", styles["Heading2"]),
                Paragraph(f"{result['events']:,} synthetic events • "
                          f"{result['training_rows']:,} training / {result['validation_rows']:,} validation / "
                          f"{result['test_rows']:,} test", styles["BodyText"])]
    for key in ("classification", "clustering", "anomaly_detection", "correlation"):
        sections.append(Paragraph(key.replace("_", " ").title(), styles["Heading2"]))
        rows = result[key]
        fields = list(rows[0])
        headers = [Paragraph(escape(field.replace("_", " ").title()), styles["BodyText"]) for field in fields]
        values = [[Paragraph(escape(f"{value:.3f}" if isinstance(value, float) else
                                   ("–" if value is None else str(value))), styles["BodyText"])
                   for value in row.values()] for row in rows]
        model_width = 125
        table = Table([headers, *values], colWidths=[model_width] +
                      [(document.width-model_width)/(len(fields)-1)] * (len(fields)-1), repeatRows=1)
        table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#CBDCED")),
                                  ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#EEF4FA")]),
                                  ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        sections.append(table)
    sections.append(Paragraph("Method and interpretation", styles["Heading2"]))
    for note in result["notes"]:
        sections.extend([Paragraph(escape(note), styles["BodyText"]), Spacer(1, 4)])
    document.build(sections)
    return stream.getvalue()
