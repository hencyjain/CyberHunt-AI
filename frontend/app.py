"""Streamlit interface. All persisted operations go through the API."""
import json
import os
from base64 import b64decode
from math import cos, sin, tau

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

BASE = os.getenv("API_URL", "http://127.0.0.1:8000").rstrip("/")
st.set_page_config("CyberHunt AI", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
[data-testid="stSidebar"] { background: #111827; }
[data-testid="stMetric"] { background: #1E293B; padding: 16px; border-radius: 10px; }
</style>
""", unsafe_allow_html=True)


def request(method, path, binary=False, **options):
    headers = {"Authorization": f"Bearer {st.session_state.token}"} if st.session_state.get("token") else {}
    try:
        response = requests.request(method, BASE + path, headers=headers, timeout=(5, 180), **options)
        if response.status_code == 401 and headers:
            st.session_state.clear()
            st.rerun()
        if response.ok:
            return response.content if binary else response.json()
        try:
            detail = response.json().get("detail", response.reason)
        except ValueError:
            detail = response.reason
        st.error(str(detail))
    except requests.RequestException as error:
        st.error(f"Could not reach API. {error}")
    return None


def get(path, **params):
    return request("GET", path, params={key: value for key, value in params.items() if value is not None})


def post(path, **body):
    return request("POST", path, json=body)


def table(rows):
    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else:
        st.info("No records to display.")


def select_row(label, rows, display):
    if not rows:
        st.info(f"No {label.lower()} available.")
        return None
    by_id = {row["id"]: row for row in rows}
    key = st.selectbox(label, list(by_id), format_func=lambda value: display(by_id[value]))
    return by_id[key]


def show(result):
    if result is not None:
        st.json(result, expanded=False)


def chart_distribution(summary, field):
    values = summary["distributions"][field]
    if values:
        df = pd.DataFrame({"value": list(values), "events": list(values.values())})
        st.plotly_chart(px.bar(df, x="value", y="events", labels={"value": field.replace("_", " ")}), use_container_width=True)


def activity(batch_id=None, period="hour"):
    rows = get("/api/temporal/patterns", batch_id=batch_id, period=period)
    if rows:
        st.plotly_chart(px.line(rows, x="hour", y=["count", "rolling_average", "failed_authentication"], markers=True, labels={"hour": "UTC interval"}),
                        use_container_width=True)
        if any(row["spike"] for row in rows):
            table([row for row in rows if row["spike"]])
    else:
        st.info("No usable timestamps for the selected scope.")


st.sidebar.title("🛡️ CyberHunt AI")
if not st.session_state.get("token"):
    action = st.sidebar.radio("Account", ["Login", "Registration"])
    st.title(action)
    st.caption("Historical security log analysis and investigations")
    with st.form("credentials"):
        email = st.text_input("Email")
        password = st.text_input("Password", type="password", help="Minimum 12 characters")
        submitted = st.form_submit_button("Sign in" if action == "Login" else "Create account")
    if submitted and action == "Registration":
        if post("/api/auth/register", email=email, password=password):
            st.success("Account created. Select Login to sign in.")
    elif submitted:
        result = post("/api/auth/login", email=email, password=password)
        if result:
            st.session_state.token = result["access_token"]
            st.rerun()
    st.stop()

user = get("/api/auth/me")
if not user:
    st.stop()
st.sidebar.caption(user["email"])
if st.sidebar.button("Sign out"):
    post("/api/auth/logout")
    st.session_state.clear()
    st.rerun()

pages = ["Overview Dashboard", "Upload Security Logs", "Log Explorer", "Security Analytics",
         "Threat Classification", "Event Clustering", "Anomaly Detection", "Temporal Analysis",
         "Event Correlation", "Investigation Management", "Investigation Timeline", "Explainable AI",
         "Model Evaluation", "Report Center", "Settings"]
page = st.sidebar.radio("Workspace", pages)
st.title(page)


def batch_scope():
    batches = get("/api/logs/batches", limit=1000) or []
    row = select_row("Dataset", batches, lambda item: f"{item['name']} · #{item['id']}")
    if row is None:
        st.stop()
    if row["synthetic"]:
        st.caption("Synthetic historical data")
    return row["id"]


if page == "Overview Dashboard":
    metrics = get("/api/dashboard/metrics") or {}
    for start in range(0, len(metrics), 3):
        for column, (key, value) in zip(st.columns(3), list(metrics.items())[start:start+3]):
            column.metric(key.replace("_", " ").title(), value)
    summary = get("/api/analytics/summary")
    if summary and summary["events"]:
        activity()
        left, right = st.columns(2)
        with left:
            chart_distribution(summary, "severity")
        with right:
            chart_distribution(summary, "event_type")
    else:
        st.info("Load a dataset from Upload Security Logs to begin.")

elif page == "Upload Security Logs":
    files = st.file_uploader("Historical logs", accept_multiple_files=True, type=["csv", "json", "jsonl", "txt", "log"])
    adapter = st.selectbox("Dataset format", ["generic", "cicids2017", "unsw_nb15", "nsl_kdd", "hdfs", "bgl"])
    if st.button("Upload selected files", disabled=not files):
        progress = st.progress(0)
        for index, file in enumerate(files, 1):
            result = request("POST", "/api/logs/upload", files={"file": (file.name, file.getvalue())}, params={"adapter": adapter})
            if result:
                st.success(f"{result['name']} · {result['rows']} records")
            progress.progress(index / len(files))
    if st.button("Load Demo Dataset", type="primary"):
        with st.spinner("Loading synthetic historical events"):
            show(post("/api/logs/demo"))
    batches = get("/api/logs/batches", limit=1000) or []
    table(batches)
    if batches:
        batch = select_row("Dataset actions", batches, lambda item: f"{item['name']} · #{item['id']}")
        if st.button("Run Full Analysis"):
            show(post("/api/analysis/run-full", batch_id=batch["id"]))
        with st.expander("Preview, normalize or delete"):
            show(get(f"/api/logs/batches/{batch['id']}"))
            mapping = st.text_area("Field mapping as JSON", value="{}")
            if st.button("Re-normalize"):
                import json
                try:
                    show(post("/api/logs/normalize", batch_id=batch["id"], mapping=json.loads(mapping)))
                except ValueError:
                    st.error("Enter a JSON object.")
            confirmed = st.checkbox("Confirm dataset deletion")
            if st.button("Delete dataset", disabled=not confirmed):
                if request("DELETE", f"/api/logs/batches/{batch['id']}"):
                    st.rerun()
    if st.button("Refresh jobs"):
        st.toast("Job status refreshed.")
    for job in get("/api/jobs") or []:
        with st.expander(f"Job {job['id']} · {job['state']}"):
            st.progress(job["progress"])
            st.json(job)

elif page == "Log Explorer":
    batch = batch_scope()
    a, b, c, d = st.columns(4)
    filters = dict(severity=a.text_input("Severity"), event_type=b.text_input("Event type"),
                   source_ip=c.text_input("Source IP"), search=d.text_input("Search message"))
    left, right = st.columns(2)
    start = left.date_input("From UTC date", value=None)
    end = right.date_input("Through UTC date", value=None)
    if start:
        filters["start"] = f"{start}T00:00:00Z"
    if end:
        filters["end"] = f"{end}T23:59:59.999999Z"
    settings = get("/api/settings") or {"page_size": 100}
    size = settings["page_size"]
    page_number = st.number_input("Page", min_value=1, step=1)
    rows = get("/api/logs/events", batch_id=batch, offset=(page_number - 1) * size, limit=size, **filters) or []
    table(rows)
    selected = select_row("Inspect event", rows, lambda row: f"Event {row['id']}")
    if selected and st.checkbox("Show original evidence"):
        show(get(f"/api/logs/events/{selected['id']}"))

elif page == "Security Analytics":
    batch = batch_scope()
    summary = get("/api/analytics/summary", batch_id=batch)
    if summary:
        chart_distribution(summary, st.selectbox("Distribution", list(summary["distributions"])))
    numeric = get("/api/analytics/numeric", batch_id=batch)
    if numeric and numeric["histograms"]:
        field = st.selectbox("Numeric feature", list(numeric["histograms"]))
        st.plotly_chart(px.bar(numeric["histograms"][field], x="start", y="count",
                               labels={"start": field, "count": "Events"}), use_container_width=True)
        with st.expander("Descriptive statistics and correlation"):
            st.dataframe(pd.DataFrame(numeric["description"]), use_container_width=True)
            matrix = pd.DataFrame(numeric["correlations"], dtype=float)
            st.plotly_chart(px.imshow(matrix, zmin=-1, zmax=1, text_auto=".2f",
                                      color_continuous_scale="RdBu_r"), use_container_width=True)
    with st.expander("Data quality"):
        show(get("/api/analytics/data-quality", batch_id=batch))
    if st.button("Generate features"):
        show(post("/api/features/generate", batch_id=batch))
    show(get("/api/features/summary", batch_id=batch))

elif page == "Threat Classification":
    batch = batch_scope()
    algorithm = st.selectbox("Classifier", ["logistic", "tree", "forest", "xgboost"])
    label = st.selectbox("Label field", ["ground_truth_label", "event_type", "status"])
    if st.button("Train classifier"):
        with st.spinner("Fitting and evaluating classifier"):
            show(post("/api/models/train", batch_id=batch, algorithm=algorithm, label=label))
    rows = get("/api/models") or []
    model = select_row("Trained classifier", rows, lambda row: f"{row['algorithm']} · #{row['id']}")
    if model and st.button("Classify dataset"):
        show(post("/api/classification/predict", batch_id=batch, model_id=model["id"]))
    table(get("/api/classification/results", batch_id=batch, limit=1000))

elif page == "Event Clustering":
    batch = batch_scope()
    algorithm = st.selectbox("Algorithm", ["kmeans", "dbscan"])
    if algorithm == "kmeans":
        params = {"k": st.slider("Clusters", 2, 20, 3)}
    else:
        params = {"eps": st.slider("Neighborhood radius", .1, 10., 1.2),
                  "min_samples": st.slider("Minimum samples", 2, 100, 5)}
    if st.button("Group events"):
        show(post("/api/clustering/run", batch_id=batch, algorithm=algorithm, **params))
    rows = get("/api/clustering/results", batch_id=batch, limit=1000)
    if rows:
        data = pd.DataFrame(rows)
        data["cluster"] = data["cluster"].astype(str)
        st.plotly_chart(px.scatter(data, x="x", y="y", color="cluster", hover_data=["event_id"]), use_container_width=True)
    table(rows)

elif page == "Anomaly Detection":
    batch = batch_scope()
    algorithm = st.selectbox("Algorithm", ["isolation", "lof", "autoencoder"])
    fraction = .08
    if algorithm == "autoencoder":
        st.caption("Uses normal validation rows to set a reconstruction threshold. Requires PyTorch and labeled reference data.")
    else:
        fraction = st.slider("Expected unusual fraction", .01, .50, .08)
    if st.button("Score events"):
        show(post("/api/anomalies/detect", batch_id=batch, algorithm=algorithm, fraction=fraction))
    st.caption("Anomaly scores indicate statistical rarity. Confirm findings by reviewing the evidence.")
    rows = get("/api/anomalies/results", batch_id=batch, limit=1000)
    if rows:
        st.plotly_chart(px.histogram(rows, x="score", color="flagged"), use_container_width=True)
    table(rows)

elif page == "Temporal Analysis":
    activity(batch_scope(), st.selectbox("Aggregation", ["hour", "day", "week", "month"]))

elif page == "Event Correlation":
    batch = batch_scope()
    minutes = st.slider("Correlation window in minutes", 1, 120, 10)
    entity = st.selectbox("Shared attribute", ["source_ip", "destination_ip", "username", "hostname"])
    if st.button("Correlate historical events"):
        show(post("/api/correlation/run", batch_id=batch, window_minutes=minutes, entity=entity))
    rows = get("/api/correlation/groups", batch_id=batch, limit=1000) or []
    table(rows)
    group = select_row("Evidence group", rows, lambda row: f"{row.get('entity_value', row['source_ip'])} · #{row['id']}")
    if group:
        selected_ids = group["event_ids"][:100]
        points = [(cos(tau * i / len(selected_ids)), sin(tau * i / len(selected_ids))) for i in range(len(selected_ids))]
        edges_x = [v for x, _ in points for v in (0, x, None)]
        edges_y = [v for _, y in points for v in (0, y, None)]
        graph = go.Figure([
            go.Scatter(x=edges_x, y=edges_y, mode="lines", line=dict(width=1, color="#64748B"), hoverinfo="skip"),
            go.Scatter(x=[0, *(x for x, _ in points)], y=[0, *(y for _, y in points)],
                       text=[group.get("entity_value", group.get("source_ip")), *(f"Event #{i}" for i in selected_ids)],
                       mode="markers", marker=dict(size=[18, *([9] * len(points))], color="#06B6D4"),
                       hovertemplate="%{text}<extra></extra>"),
        ])
        graph.update_layout(showlegend=False, height=360, xaxis=dict(visible=False),
                            yaxis=dict(visible=False, scaleanchor="x"))
        st.plotly_chart(graph, use_container_width=True)
        if len(group["event_ids"]) > len(selected_ids):
            st.caption("The graph shows the first 100 events in the group.")
        event_id = st.selectbox("Inspect linked event", group["event_ids"])
        if st.button("Open event evidence"):
            show(get(f"/api/logs/events/{event_id}"))
        show(get(f"/api/correlation/groups/{group['id']}"))

elif page in {"Investigation Management", "Investigation Timeline"}:
    if page == "Investigation Management":
        with st.form("new-investigation"):
            title = st.text_input("Title")
            description = st.text_area("Description")
            severity = st.selectbox("Severity", ["low", "medium", "high", "critical"], index=1)
            if st.form_submit_button("Create investigation"):
                show(post("/api/investigations", title=title, description=description, severity=severity))
    cases = get("/api/investigations") or []
    case = select_row("Investigation", cases, lambda row: f"{row['title']} · {row['status']}")
    if case:
        path = f"/api/investigations/{case['id']}"
        if page == "Investigation Management":
            with st.form("edit-investigation"):
                title = st.text_input("Investigation title", case["title"])
                description = st.text_area("Investigation description", case["description"])
                statuses = ["open", "review", "resolved", "closed"]
                status = st.selectbox("Status", statuses, index=statuses.index(case["status"]))
                if st.form_submit_button("Save investigation"):
                    show(request("PATCH", path, json=dict(title=title, description=description, status=status)))
            with st.form("attach-events"):
                ids = st.text_input("Event IDs, separated by commas")
                if st.form_submit_button("Link evidence"):
                    try:
                        show(post(path + "/events", event_ids=[int(value) for value in ids.split(",")]))
                    except ValueError:
                        st.error("Enter comma-separated numeric event IDs.")
            with st.form("case-note"):
                note = st.text_area("Analyst note")
                if st.form_submit_button("Add note"):
                    show(post(path + "/notes", text=note))
        rows = get(path + "/timeline")
        if rows and page == "Investigation Timeline":
            available = [row for row in rows if row["timestamp"]]
            if available:
                st.plotly_chart(px.scatter(available, x="timestamp", y="event_type", color="severity",
                                           hover_data=["event_id", "message"]), use_container_width=True)
        table(rows)
        detail = get(path)
        if detail:
            table(detail["notes"])

elif page == "Explainable AI":
    event_id = st.number_input("Event ID", min_value=1, step=1)
    if st.button("Inspect evidence and model outputs"):
        st.session_state.pop("event_explanation", None)
        evidence = get(f"/api/explanations/{event_id}")
        if evidence:
            st.session_state.event_explanation = (event_id, evidence)
    explanation_id, evidence = st.session_state.get("event_explanation", (None, None))
    if explanation_id == event_id:
        shap = evidence.get("linear_shap")
        if shap:
            contributions = shap["contributions"]
            st.subheader(f"Why the model predicted {shap['label']}")
            st.caption("Linear SHAP in log-odds, referenced to the average training input.")
            figure = go.Figure(go.Waterfall(
                orientation="h",
                measure=["absolute", *(["relative"] * len(contributions)), "total"],
                y=["Training baseline", *(item["feature"] for item in contributions), "Event prediction"],
                x=[shap["baseline_logit"], *(item["value"] for item in contributions), 0],
            ))
            figure.update_yaxes(autorange="reversed")
            figure.update_xaxes(title="Log-odds")
            st.plotly_chart(figure, use_container_width=True)
        with st.expander("Evidence and model outputs", expanded=True):
            st.json(evidence)
    if st.button("Find similar log messages"):
        show(get(f"/api/nlp/similar/{event_id}"))

elif page == "Model Evaluation":
    st.subheader("Compare approaches")
    batches = get("/api/logs/batches", limit=1000) or []
    demo_batches = [row for row in batches if row.get("synthetic")]
    chosen = select_row("Demo dataset", demo_batches, lambda row: f"{row['name']} · #{row['id']}")
    if chosen:
        batch_id = chosen["id"]
        if st.button("Run model comparison", type="primary"):
            st.session_state.pop("evaluation_benchmark", None)
            with st.spinner("Evaluating classifiers, clusters, anomalies, and correlations"):
                result = post("/api/evaluation/compare", batch_id=batch_id)
            if result:
                st.session_state.evaluation_benchmark = (batch_id, result)
        selected_id, result = st.session_state.get("evaluation_benchmark", (None, None))
        if selected_id == batch_id:
            st.caption(f"{result['events']:,} synthetic events · {result['test_rows']:,} held-out events")
            categories = ("classification", "clustering", "anomaly_detection", "correlation")
            for tab, key in zip(st.tabs([key.replace("_", " ").title() for key in categories]), categories):
                with tab:
                    table(result[key])
            with st.expander("Method and interpretation"):
                for note in result["notes"]:
                    st.write(note)
            pdf, data = st.columns(2)
            pdf.download_button("Download PDF report", b64decode(result["report_base64"]),
                                "CyberHunt-AI-Model-Evaluation.pdf", "application/pdf")
            data.download_button("Download metrics JSON", json.dumps(
                {key: value for key, value in result.items() if key != "report_base64"}, indent=2),
                "CyberHunt-AI-Model-Evaluation.json", "application/json")
    else:
        st.caption("Load a demo dataset from Upload Security Logs to run a reproducible comparison.")
    st.subheader("Trained model registry")
    models = get("/api/models") or []
    comparison = []
    evaluations = {}
    for model in models:
        metrics = get(f"/api/models/{model['id']}/metrics")
        if metrics:
            evaluations[model["id"]] = metrics
            comparison.append(model | {key: value for key, value in metrics.items() if not isinstance(value, list)})
    table(comparison)
    model = select_row("Model", models, lambda row: f"{row['algorithm']} · #{row['id']}")
    if model:
        if st.button("Activate model"):
            show(post(f"/api/models/{model['id']}/activate"))
        metrics = evaluations.get(model["id"])
        if metrics:
            st.plotly_chart(px.imshow(metrics["confusion_matrix"], x=metrics["classes"], y=metrics["classes"],
                                      labels=dict(x="Predicted", y="Observed", color="Events"), text_auto=True),
                            use_container_width=True)
            table(metrics.get("global_importance"))
            if metrics.get("roc_curve"):
                roc, pr = st.columns(2)
                with roc:
                    st.plotly_chart(px.line(metrics["roc_curve"], x="false_positive_rate", y="true_positive_rate", title="ROC curve"),
                                    use_container_width=True)
                with pr:
                    st.plotly_chart(px.line(metrics["precision_recall_curve"], x="recall", y="precision", title="Precision–recall curve"),
                                    use_container_width=True)

elif page == "Report Center":
    cases = get("/api/investigations") or []
    case = select_row("Investigation", cases, lambda row: row["title"])
    if case:
        fmt = st.selectbox("Report format", ["pdf", "csv", "json"])
        if st.button("Generate report"):
            show(post("/api/reports/generate", investigation_id=case["id"], format=fmt))
    rows = get("/api/reports") or []
    report = select_row("Saved report", rows, lambda row: f"{row['title']} · {row['format']} · #{row['id']}")
    if report:
        if st.button("Preview report data"):
            show(get(f"/api/reports/{report['id']}/preview"))
        if st.button("Prepare download"):
            content = request("GET", f"/api/reports/{report['id']}/download", binary=True)
            if content:
                st.download_button("Download investigation report", content,
                                   f"investigation-{report['id']}.{report['format']}")
        if st.checkbox("Confirm report deletion") and st.button("Delete report"):
            if request("DELETE", f"/api/reports/{report['id']}"):
                st.rerun()
    export = st.selectbox("Power BI export", ["security_events", "classification_results", "anomaly_results",
                                            "correlation_groups", "investigations", "model_metrics",
                                            "dashboard_summary"])
    if st.button("Prepare CSV"):
        content = request("GET", f"/api/exports/{export}", binary=True)
        if content:
            st.download_button("Download CSV", content, f"{export}.csv")

else:
    settings = get("/api/settings") or {"timezone": "UTC", "page_size": 100}
    with st.form("settings"):
        timezone = st.text_input("IANA timezone", settings["timezone"])
        page_size = st.number_input("Preferred page size", 10, 1000, settings["page_size"])
        if st.form_submit_button("Save preferences"):
            show(request("PATCH", "/api/settings", json=dict(timezone=timezone, page_size=page_size)))
    with st.form("password"):
        old = st.text_input("Current password", type="password")
        new = st.text_input("New password", type="password")
        if st.form_submit_button("Change password"):
            if post("/api/auth/change-password", current_password=old, new_password=new):
                st.session_state.clear()
                st.rerun()
    if user["role"] == "admin":
        st.subheader("Account directory")
        table(get("/api/admin/users"))
        st.subheader("Audit history")
        table(get("/api/admin/audit"))
