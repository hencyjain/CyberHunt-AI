import json

from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from backend.ingest import normalize, parse
from backend.main import app


def account(client, name):
    credentials = {"email": f"{name}@example.org", "password": "Testing-password-2026"}
    assert client.post("/api/auth/register", json=credentials).status_code == 201
    result = client.post("/api/auth/login", json=credentials)
    assert result.is_success
    return {"Authorization": "Bearer " + result.json()["access_token"]}


def run(client, method, path, headers, **kwargs):
    response = client.request(method, path, headers=headers, **kwargs)
    assert response.is_success, (path, response.status_code, response.text)
    return response.json()


def test_full_workflow():
    with TestClient(app) as client:
        owner = account(client, "owner")
        other = account(client, "other")
        assert client.get("/health").json() == {"status": "ok"}
        assert client.get("/api/logs/events").status_code == 401
        assert client.get("/api/admin/audit", headers=owner).status_code == 403
        batch = run(client, "POST", "/api/logs/demo?count=10000", owner)
        body = {"batch_id": batch["id"]}
        event = run(client, "GET", "/api/logs/events?limit=1", owner)[0]
        assert run(client, "GET", f"/api/logs/events/{event['id']}", owner)["raw"]["source_ip"] == event["source_ip"]
        assert client.get(f"/api/logs/events/{event['id']}", headers=other).status_code == 404
        job = run(client, "POST", "/api/analysis/run-full", owner, json=body)
        status = run(client, "GET", f"/api/jobs/{job['id']}", owner)
        assert status["state"] == "Completed", status
        assert status["results"]["classification"]["predicted"] == 10000
        assert status["results"]["anomalies"]["flagged"] > 0
        assert status["results"]["correlation"]["groups"] > 0
        assert status["results"]["correlation"]["pairwise_f1"] > 0
        assert run(client, "GET", f"/api/analytics/numeric?batch_id={batch['id']}", owner)["histograms"]
        assert len(run(client, "GET", f"/api/temporal/patterns?batch_id={batch['id']}&period=day", owner)) > 1
        assert run(client, "GET", f"/api/nlp/similar/{event['id']}", owner)["method"] == "tf-idf"
        models = run(client, "GET", "/api/models", owner)
        metrics = run(client, "GET", f"/api/models/{models[0]['id']}/metrics", owner)
        print("FULL_DEMO", json.dumps({"classifier": metrics, **status["results"]}, default=str))
        case = run(client, "POST", "/api/investigations", owner, json={"title": "Historical evidence review"})
        endpoint = f"/api/investigations/{case['id']}"
        assert run(client, "POST", endpoint + "/events", owner, json={"event_ids": [event["id"]]})["linked"] == 1
        assert run(client, "PATCH", endpoint, owner, json={"status": "review"})["status"] == "review"
        run(client, "POST", endpoint + "/notes", owner, json={"text": "Evidence checked."})
        assert run(client, "GET", endpoint + "/timeline", owner)[0]["event_id"] == event["id"]
        explanation = run(client, "GET", f"/api/explanations/{event['id']}", owner)
        assert explanation["evidence"]["id"] == event["id"]
        assert explanation["local_logit_contributions"]
        shap = explanation["linear_shap"]
        import math
        assert math.isclose(shap["baseline_logit"] + sum(row["value"] for row in shap["contributions"]),
                            shap["event_logit"])
        prediction = explanation["predictions"][-1]
        assert math.isclose(1 / (1 + math.exp(-shap["event_logit"])), prediction["confidence"])
        for fmt, prefix in (("pdf", b"%PDF"), ("csv", b"\xef\xbb\xbf"), ("json", b"{")):
            report = run(client, "POST", "/api/reports/generate", owner, json={"investigation_id": case["id"], "format": fmt})
            url = f"/api/reports/{report['id']}/download"
            response = client.get(url, headers=owner)
            assert response.is_success and response.content.startswith(prefix)
            if fmt == "pdf":
                from io import BytesIO
                from pypdf import PdfReader
                pdf = PdfReader(BytesIO(response.content))
                assert len(pdf.pages) >= 2 and "CyberHunt AI" in pdf.pages[0].extract_text()
            assert client.get(url, headers=other).status_code == 404
        assert client.get("/api/exports/security_events", headers=owner).is_success
    with TestClient(app) as client:
        assert run(client, "GET", "/api/dashboard/metrics", owner)["normalized_events"] == 10000
        run(client, "POST", "/api/auth/logout", owner)
        assert client.get("/api/auth/me", headers=owner).status_code == 401


def test_upload_and_mapping():
    with TestClient(app) as client:
        owner = account(client, "upload")
        sample = b"time,src_ip,category\n2025-01-01T05:30:00+05:30,192.0.2.1,auth\ninvalid,junk,bad"
        options = {"files": {"file": ("../../sample.csv", sample)}}
        batch = run(client, "POST", "/api/logs/upload", owner, **options)
        duplicate = run(client, "POST", "/api/logs/upload", owner, **options)
        assert batch["name"] == "sample.csv" and duplicate["already_loaded"]
        run(client, "POST", "/api/logs/normalize", owner,
            json={"batch_id": batch["id"], "mapping": {"event_type": "category"}})
        rows = run(client, "GET", "/api/logs/events?event_type=auth", owner)
        assert rows[0]["timestamp"] == "2025-01-01T00:00:00+00:00"
        quality = run(client, "GET", "/api/analytics/data-quality", owner)
        assert quality["errors"] == {"invalid timestamp": 1, "invalid source_ip": 1}
        run(client, "DELETE", f"/api/logs/batches/{batch['id']}", owner)
        assert run(client, "GET", "/api/logs/events", owner) == []


def test_parsers():
    assert parse("a.json", b'{"events":[{"message":"hello"}]}')[0]["message"] == "hello"
    assert parse("a.jsonl", b'{"message":"hello"}\ninvalid')[1]["_error"]
    log = b"2025-01-01T00:00:00Z gateway sshd: Failed password for demo from 192.0.2.1 port 22"
    result = normalize(parse("a.log", log)[0], {})
    assert result["status"] == "failed" and result["source_port"] == 22


def test_ui_loads():
    ui = AppTest.from_file("frontend/app.py").run()
    assert not ui.exception and ui.title[0].value == "Login"
    ui.sidebar.radio[0].set_value("Registration").run()
    assert not ui.exception and ui.title[0].value == "Registration"


def test_alternative_algorithms_and_nlp():
    from backend.analysis import anomalies, cluster, train
    from backend.experiments import text_analysis
    from backend.ingest import demo

    rows = [normalize(raw, {}) | {"id": index} for index, raw in enumerate(demo(500), 1)]
    for classifier in ("tree", "forest"):
        _, metrics = train(rows, classifier)
        assert metrics["train_rows"] == 300 and metrics["test_rows"] == 100
    assigned, _ = cluster(rows, "dbscan")
    assert len(assigned) == 500
    scores = anomalies(rows, "lof")
    assert len(scores) == 500 and scores[0]["score"] >= scores[-1]["score"]
    nlp = text_analysis(["authentication failed", "authentication failed", "connection accepted"])
    assert nlp["neighbors"][0]["index"] == 1 and "authentication" in nlp["keywords"]


def test_invalid_inputs_and_partial_job(monkeypatch):
    import sys
    with TestClient(app) as client:
        owner = account(client, "invalid")
        for name, content in (
            ("empty.csv", b"timestamp,message\n"),
            ("malformed.csv", b"timestamp,message\na,b,c"),
            ("malformed.json", b'{"events": ['),
            ("nonfinite.json", b'[{"duration":NaN}]'),
            ("odd.exe", b"irrelevant"),
        ):
            response = client.post("/api/logs/upload", headers=owner, files={"file": (name, content)})
            assert response.status_code == 422, (name, response.text)
        csv_data = b"time,message\n" + b"\n".join(
            f"2025-01-01T00:0{index}:00Z,event {index}".encode() for index in range(8)
        )
        batch = run(client, "POST", "/api/logs/upload", owner, files={"file": ("empty-labels.csv", csv_data)})
        body = {"batch_id": batch["id"]}
        for endpoint, invalid in (
            ("/api/models/train", {"algorithm": "bad"}),
            ("/api/clustering/run", {"k": 30}),
            ("/api/anomalies/detect", {"fraction": .9}),
        ):
            assert client.post(endpoint, headers=owner, json=body | invalid).status_code == 422
        monkeypatch.setitem(sys.modules, "torch", None)
        response = client.post("/api/anomalies/detect", headers=owner, json=body | {"algorithm": "autoencoder"})
        assert response.status_code == 422 and "PyTorch" in response.json()["detail"]
        job = run(client, "POST", "/api/analysis/run-full", owner, json=body)
        state = run(client, "GET", f"/api/jobs/{job['id']}", owner)
        assert state["state"] == "Partially Completed" and "classification" in state["errors"]
        assert state["results"]["features"]["generated"] == 8


def test_password_change_and_settings():
    with TestClient(app) as client:
        owner = account(client, "settings")
        settings = run(client, "PATCH", "/api/settings", owner, json={"timezone": "Asia/Kolkata", "page_size": 50})
        assert settings["timezone"] == "Asia/Kolkata" and settings["page_size"] == 50
        assert client.patch("/api/settings", headers=owner, json={"timezone": "invalid"}).status_code == 422
        params = {"current_password": "Testing-password-2026", "new_password": "Updated-password-2026"}
        run(client, "POST", "/api/auth/change-password", owner, json=params)
        assert client.get("/api/auth/me", headers=owner).status_code == 401
        assert client.post("/api/auth/login", json={"email": "settings@example.org", "password": params["new_password"]}).is_success


def test_comparison_download_and_access():
    from base64 import b64decode
    from io import BytesIO

    from pypdf import PdfReader

    with TestClient(app) as client:
        owner = account(client, "evaluation")
        other = account(client, "evaluation-other")
        batch = run(client, "POST", "/api/logs/demo?count=500", owner)
        body = {"batch_id": batch["id"]}
        path = "/api/evaluation/compare"
        assert client.post(path, headers=other, json=body).status_code == 404
        result = run(client, "POST", path, owner, json=body)
        assert (result["training_rows"], result["validation_rows"], result["test_rows"]) == (300, 100, 100)
        assert len(result["classification"]) == 3
        assert len(result["clustering"]) == len(result["anomaly_detection"]) == 2
        assert 0 <= result["correlation"][0]["pairwise_f1"] <= 1
        pages = PdfReader(BytesIO(b64decode(result["report_base64"]))).pages
        content = " ".join(page.extract_text() for page in pages)
        assert "Model Evaluation" in content and "Isolation Forest" in content
