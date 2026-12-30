"""Authenticated API for CyberHunt AI."""
import csv
from base64 import b64encode
import hashlib
import io
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock
from typing import Annotated, Literal

import joblib
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import BackgroundTasks, Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen.canvas import Canvas
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import analysis, benchmark
from .adapters import adapt, headerless_nsl
from .ingest import FIELDS, demo, normalize, parse
from .storage import DATA, Base, User, add, engine, models, query, session, view

passwords = PasswordHasher()
bearer = HTTPBearer(auto_error=False)
batch_write_lock = Lock()
job_submit_lock = Lock()


def now():
    return datetime.now(timezone.utc).isoformat()


def signing_key():
    configured = os.getenv("JWT_SECRET")
    if configured:
        if len(configured) < 32:
            raise RuntimeError("JWT_SECRET must contain at least 32 characters")
        return configured
    path = DATA / ".jwt-key"
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            stream.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    return path.read_text().strip()


@asynccontextmanager
async def lifespan(app):
    app.state.secret = signing_key()
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        for job in db.scalars(select(models["analysis_jobs"])):
            if job.payload["state"] in {"Pending", "Running"}:
                job.payload = {**job.payload, "state": "Failed", "error": "Server restarted before completion"}
        admin_email, admin_password = os.getenv("CYBERHUNT_ADMIN_EMAIL"), os.getenv("CYBERHUNT_ADMIN_PASSWORD")
        if admin_email and admin_password:
            email = admin_email.strip().lower()
            if len(admin_password) < 12:
                raise RuntimeError("Administrator password must contain at least 12 characters")
            if not db.query(User).filter_by(email=email).first():
                db.add(User(email=email, password=passwords.hash(admin_password), role="admin"))
        db.commit()
    yield


app = FastAPI(title="CyberHunt AI", version="1.0.0", lifespan=lifespan)
DB = Annotated[Session, Depends(session)]


def current_user(db: DB, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if credentials:
        try:
            claims = jwt.decode(credentials.credentials, app.state.secret, algorithms=["HS256"],
                                options={"require": ["exp", "sub", "ver"]})
            user = db.get(User, int(claims["sub"]))
            if user and user.token_version == claims["ver"]:
                return user
        except (jwt.InvalidTokenError, ValueError):
            pass
    raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})


Current = Annotated[User, Depends(current_user)]


class Credentials(BaseModel):
    email: str = Field(max_length=254, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    password: str = Field(min_length=12, max_length=128)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class BatchRequest(BaseModel):
    batch_id: int = Field(gt=0)


class MappingRequest(BatchRequest):
    mapping: dict[str, str] = Field(default_factory=dict, max_length=25)


class TrainRequest(BatchRequest):
    algorithm: Literal["logistic", "tree", "forest", "xgboost"] = "logistic"
    label: Literal["ground_truth_label", "event_type", "status"] = "ground_truth_label"


class PredictRequest(BatchRequest):
    model_id: int | None = None


class ClusterRequest(BatchRequest):
    algorithm: Literal["kmeans", "dbscan"] = "kmeans"
    k: int = Field(default=3, ge=2, le=20)
    eps: float = Field(default=1.2, gt=0, le=20)
    min_samples: int = Field(default=5, ge=2, le=100)


class AnomalyRequest(BatchRequest):
    algorithm: Literal["isolation", "lof", "autoencoder"] = "isolation"
    fraction: float = Field(default=.08, gt=0, le=.5)


class CorrelationRequest(BatchRequest):
    window_minutes: int = Field(default=10, ge=1, le=120)
    entity: Literal["source_ip", "destination_ip", "username", "hostname"] = "source_ip"


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=1, max_length=150)
    description: str = Field(default="", max_length=4000)
    severity: Literal["low", "medium", "high", "critical"] = "medium"


class InvestigationPatch(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=150)
    description: str | None = Field(default=None, max_length=4000)
    status: Literal["open", "review", "resolved", "closed"] | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None


class EventLinks(BaseModel):
    event_ids: list[int] = Field(min_length=1, max_length=500)


class Note(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class ReportRequest(BaseModel):
    investigation_id: int
    format: Literal["pdf", "csv", "json"] = "pdf"


class Settings(BaseModel):
    timezone: str = Field(default="UTC", max_length=80)
    page_size: int = Field(default=100, ge=10, le=1000)


PageSize = Annotated[int, Query(ge=1, le=1000)]
Offset = Annotated[int, Query(ge=0)]


def owned(db, name, user_id, record_id):
    row = query(db, name, user_id).filter_by(id=record_id).first()
    if row is None:
        raise HTTPException(404, "Record not found")
    return row


def audit(db, user_id, action, **details):
    add(db, "audit_logs", user_id, dict(action=action, at=now(), **details))


def check_password(user, password):
    try:
        return user and passwords.verify(user.password, password)
    except VerificationError:
        return False


@app.get("/health")
def health(db: DB):
    db.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.post("/api/auth/register", status_code=201)
def register(body: Credentials, db: DB):
    email = body.email.lower()
    reserved = os.getenv("CYBERHUNT_ADMIN_EMAIL", "").strip().lower()
    if email == reserved:
        raise HTTPException(409, "Email unavailable")
    user = User(email=email, password=passwords.hash(body.password))
    db.add(user)
    try:
        db.flush()
        audit(db, user.id, "register")
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Email unavailable")
    return {"id": user.id, "email": user.email, "role": user.role}


@app.post("/api/auth/login")
def login(body: Credentials, db: DB):
    user = db.query(User).filter_by(email=body.email.lower()).first()
    if not check_password(user, body.password):
        raise HTTPException(401, "Invalid credentials")
    token = jwt.encode(dict(sub=str(user.id), ver=user.token_version,
                            exp=datetime.now(timezone.utc) + timedelta(minutes=int(os.getenv("CYBERHUNT_TOKEN_MINUTES", "120")))), app.state.secret, algorithm="HS256")
    audit(db, user.id, "login")
    db.commit()
    return {"access_token": token, "token_type": "bearer"}


@app.get("/api/auth/me")
def me(user: Current):
    return {"id": user.id, "email": user.email, "role": user.role}


@app.post("/api/auth/logout")
def logout(db: DB, user: Current):
    user.token_version += 1
    audit(db, user.id, "logout")
    db.commit()
    return {"status": "signed out"}


@app.post("/api/auth/change-password")
def change_password(body: PasswordChange, db: DB, user: Current):
    if not check_password(user, body.current_password):
        raise HTTPException(403, "Incorrect current password")
    user.password = passwords.hash(body.new_password)
    user.token_version += 1
    audit(db, user.id, "password_changed")
    db.commit()
    return {"status": "password changed"}


@app.get("/api/admin/audit")
def admin_audit(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required")
    table = models["audit_logs"]
    return [view(row) | {"user_id": row.owner} for row in db.query(table).order_by(table.id.desc()).offset(offset).limit(limit)]


@app.get("/api/admin/users")
def admin_users(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required")
    return [{"id": row.id, "email": row.email, "role": row.role}
            for row in db.query(User).order_by(User.id).offset(offset).limit(limit)]


def raw_digest(raw):
    return hashlib.sha256(json.dumps(raw, sort_keys=True, allow_nan=False).encode()).hexdigest()


def save_batch(db, owner, name, rows, digest, size, synthetic=False, adapter="generic"):
    for row in query(db, "upload_batches", owner):
        if row.payload["sha256"] == digest:
            return view(row) | {"already_loaded": True}
    batch = add(db, "upload_batches", owner, dict(name=name, sha256=digest, size=size,
                rows=len(rows), columns=len({key for row in rows for key in row}),
                synthetic=synthetic, adapter=adapter, created_at=now()))
    db.flush()
    seen = set()
    raw_rows = []
    for raw in rows:
        key = raw_digest(raw)
        raw_rows.append(add(db, "raw_logs", owner, {"record": raw, "duplicate": key in seen}, batch.id))
        seen.add(key)
    db.flush()
    for row in raw_rows:
        if not row.payload["duplicate"]:
            add(db, "normalized_events", owner, normalize(adapt(row.payload["record"], adapter), {}) |
                {"batch_id": batch.id, "raw_log_reference": row.id, "created_at": now()}, row.id)
    audit(db, owner, "batch_loaded", batch_id=batch.id)
    db.commit()
    return view(batch)


@app.post("/api/logs/upload", status_code=201)
def upload(db: DB, user: Current, file: UploadFile = File(),
           adapter: Literal["generic", "cicids2017", "unsw_nb15", "nsl_kdd", "hdfs", "bgl"] = "generic"):
    limit = int(os.getenv("CYBERHUNT_UPLOAD_LIMIT", str(20 * 1024 * 1024)))
    try:
        content = file.file.read(limit + 1)
        if len(content) > limit:
            raise HTTPException(413, "File size limit exceeded")
        name = Path((file.filename or "").replace(chr(92), "/")).name[:200]
        max_rows = int(os.getenv("CYBERHUNT_MAX_ROWS", "25000"))
        rows = headerless_nsl(content, max_rows) if adapter == "nsl_kdd" else parse(name, content, max_rows=max_rows)
        with batch_write_lock:
            return save_batch(db, user.id, name, rows, hashlib.sha256(content).hexdigest(), len(content), adapter=adapter)
    except (ValueError, TypeError, UnicodeError, csv.Error) as exc:
        db.rollback()
        raise HTTPException(422, str(exc))
    finally:
        file.file.close()


@app.post("/api/logs/demo", status_code=201)
def load_demo(db: DB, user: Current, count: Annotated[int, Query(ge=500, le=10000)] = 10000):
    rows = list(demo(count))
    data = json.dumps(rows).encode()
    with batch_write_lock:
        return save_batch(db, user.id, "Synthetic historical events", rows, hashlib.sha256(data).hexdigest(), len(data), True)


def batch_events(db, owner, batch_id=None):
    statement = query(db, "normalized_events", owner)
    if batch_id is not None:
        owned(db, "upload_batches", owner, batch_id)
        raw = models["raw_logs"]
        statement = statement.join(raw, models["normalized_events"].parent == raw.id).filter(raw.parent == batch_id)
    return statement


def collect_events(db, owner, batch_id):
    events = [view(row) for row in batch_events(db, owner, batch_id)]
    if not events:
        raise HTTPException(422, "No normalized events in the batch")
    return events


@app.get("/api/logs/batches")
def batches(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    return [view(row) for row in query(db, "upload_batches", user.id).offset(offset).limit(limit)]


@app.get("/api/logs/batches/{id}")
def batch_detail(id: int, db: DB, user: Current):
    batch = owned(db, "upload_batches", user.id, id)
    return view(batch) | {"preview": [view(row) for row in batch_events(db, user.id, id).limit(10)]}


@app.delete("/api/logs/batches/{id}")
def delete_batch(id: int, db: DB, user: Current):
    row = owned(db, "upload_batches", user.id, id)
    for job in query(db, "analysis_jobs", user.id, id):
        if job.payload["state"] in {"Pending", "Running"}:
            raise HTTPException(409, "Analysis is in progress")
    model_ids = [model.id for model in query(db, "model_registry", user.id, id)]
    db.delete(row)
    audit(db, user.id, "batch_deleted", batch_id=id)
    db.commit()
    (DATA / f"autoencoder-{user.id}-{id}.pt").unlink(missing_ok=True)
    for model_id in model_ids:
        artifact_path(user.id, model_id).unlink(missing_ok=True)
    return {"deleted": id}


@app.get("/api/logs/events")
def events(db: DB, user: Current, batch_id: int | None = None, severity: str | None = None,
           event_type: str | None = None, source_ip: str | None = None, search: str | None = None,
           start: datetime | None = None, end: datetime | None = None, limit: PageSize = 100, offset: Offset = 0):
    statement = batch_events(db, user.id, batch_id)
    column = models["normalized_events"].payload
    for key, value in (("severity", severity), ("event_type", event_type), ("source_ip", source_ip)):
        if value:
            statement = statement.filter(column[key].as_string() == value)
    for when, lower in ((start, True), (end, False)):
        if when:
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
            stamp = when.astimezone(timezone.utc).isoformat()
            field = column["timestamp"].as_string()
            statement = statement.filter(field >= stamp if lower else field <= stamp)
    if search:
        statement = statement.filter(column["message"].as_string().icontains(search, autoescape=True))
    return [view(row) for row in statement.order_by(statement.column_descriptions[0]["entity"].id).offset(offset).limit(limit)]


@app.get("/api/logs/events/{id}")
def event_detail(id: int, db: DB, user: Current):
    event = owned(db, "normalized_events", user.id, id)
    raw = owned(db, "raw_logs", user.id, event.parent)
    return view(event) | {"raw": raw.payload["record"]}


@app.post("/api/logs/normalize")
def remap(body: MappingRequest, db: DB, user: Current):
    batch = owned(db, "upload_batches", user.id, body.batch_id)
    rows = batch_events(db, user.id, body.batch_id).all()
    if set(body.mapping) - set(FIELDS):
        raise HTTPException(422, "Unknown normalized field")
    for row in rows:
        raw = db.get(models["raw_logs"], row.parent)
        row.payload = row.payload | normalize(adapt(raw.payload["record"], batch.payload.get("adapter", "generic")), body.mapping)
    for name in ("event_features", "clusters", "anomalies", "predictions", "threat_indicators"):
        related = db.query(models[name]).filter(models[name].parent.in_(
            batch_events(db, user.id, body.batch_id).with_entities(models["normalized_events"].id).order_by(None).statement))
        related.delete(synchronize_session=False)
    query(db, "correlation_groups", user.id, body.batch_id).delete()
    audit(db, user.id, "normalization_updated", batch_id=body.batch_id)
    db.commit()
    return {"normalized": len(rows)}


def save_event_results(db, owner, name, records, event_ids):
    model = models[name]
    for index in range(0, len(event_ids), 500):
        db.query(model).filter(model.owner == owner, model.parent.in_(event_ids[index:index+500])).delete(synchronize_session=False)
    if records:
        db.bulk_insert_mappings(model, [{"owner": owner, "parent": row["event_id"], "payload": row} for row in records])


def generate_features(db, owner, records):
    features = analysis.event_features(records)
    save_event_results(db, owner, "event_features", features, [row["id"] for row in records])
    return {"generated": len(features), "fields": analysis.NUMERIC + analysis.CATEGORICAL + analysis.HISTORY_FIELDS}


@app.post("/api/features/generate")
def features_generate(body: BatchRequest, db: DB, user: Current):
    result = generate_features(db, user.id, collect_events(db, user.id, body.batch_id))
    db.commit()
    return result


def results(db, name, owner, batch_id, limit=100, offset=0):
    statement = query(db, name, owner)
    if batch_id is not None:
        ids = batch_events(db, owner, batch_id).with_entities(models["normalized_events"].id).order_by(None).statement
        statement = statement.filter(models[name].parent.in_(ids))
    return [view(row) for row in statement.order_by(statement.column_descriptions[0]["entity"].id).offset(offset).limit(limit)]


@app.get("/api/features/summary")
def features_summary(db: DB, user: Current, batch_id: int | None = None):
    return {"fields": analysis.NUMERIC + analysis.CATEGORICAL + analysis.HISTORY_FIELDS,
            "examples": results(db, "event_features", user.id, batch_id, 10)}


def summarize(records):
    from collections import Counter
    fields = ("severity", "event_type", "protocol", "status", "source_ip", "destination_ip", "ground_truth_label")
    return {"events": len(records), "valid_timestamps": sum(bool(r["timestamp"]) for r in records),
            "distributions": {field: dict(Counter(r[field] or "unknown" for r in records).most_common(30)) for field in fields}}


@app.get("/api/analytics/summary")
@app.get("/api/analytics/distribution")
def analytics_summary(db: DB, user: Current, batch_id: int | None = None):
    return summarize([view(row) for row in batch_events(db, user.id, batch_id)])


@app.get("/api/analytics/numeric")
def numeric_summary(db: DB, user: Current, batch_id: int):
    import numpy as np
    import pandas as pd

    records = collect_events(db, user.id, batch_id)
    fields = ["bytes_sent", "bytes_received", "packet_count", "duration"]
    frame = pd.DataFrame(records)[fields].apply(pd.to_numeric, errors="coerce")
    selected = frame.loc[:, frame.notna().any()]
    if selected.empty:
        return {"description": {}, "histograms": {}, "correlations": {}}
    description = selected.describe().astype(object)
    correlations = selected.corr().astype(object)
    histograms = {}
    for key in selected:
        counts, edges = np.histogram(selected[key].dropna(), bins=30)
        histograms[key] = [{"start": float(edge), "count": int(count)} for edge, count in zip(edges, counts)]
    return {"description": description.where(description.notna(), None).to_dict(),
            "histograms": histograms, "correlations": correlations.where(correlations.notna(), None).to_dict()}


@app.get("/api/analytics/timeseries")
@app.get("/api/temporal/patterns")
def timeseries(db: DB, user: Current, batch_id: int | None = None,
               period: Literal["hour", "day", "week", "month"] = "hour"):
    return analysis.temporal([view(row) for row in batch_events(db, user.id, batch_id)], period)


@app.get("/api/analytics/data-quality")
def data_quality(db: DB, user: Current, batch_id: int | None = None):
    from collections import Counter
    if batch_id is not None:
        owned(db, "upload_batches", user.id, batch_id)
    records = [view(row) for row in batch_events(db, user.id, batch_id)]
    return {"errors": dict(Counter(error for row in records for error in row["errors"])),
            "missing": {field: sum(row[field] is None for row in records) for field in FIELDS},
            "duplicate_rows": sum(row.payload["duplicate"] for row in query(db, "raw_logs", user.id, batch_id))}


def artifact_path(owner, model_id):
    return DATA / f"model-{owner}-{model_id}.joblib"


def train_model(db, owner, body, records):
    try:
        artifact, metrics = analysis.train(records, body.algorithm, body.label)
    except (ValueError, ImportError) as exc:
        raise HTTPException(422, str(exc))
    batch = owned(db, "upload_batches", owner, body.batch_id)
    row = add(db, "model_registry", owner, {"algorithm": body.algorithm, "label_field": body.label,
              "batch_id": body.batch_id, "synthetic": batch.payload["synthetic"], "created_at": now(), "active": False},
              body.batch_id)
    db.flush()
    path = artifact_path(owner, row.id)
    tmp = path.with_suffix(".tmp")
    try:
        joblib.dump(artifact, tmp)
        tmp.replace(path)
        metrics["artifact_bytes"] = path.stat().st_size
        add(db, "model_metrics", owner, metrics, row.id)
        audit(db, owner, "model_trained", model_id=row.id)
        db.commit()
    except Exception:
        tmp.unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        raise
    return view(row) | {"metrics": metrics}


@app.post("/api/evaluation/compare")
def compare_models(body: BatchRequest, db: DB, user: Current):
    batch = owned(db, "upload_batches", user.id, body.batch_id)
    if not batch.payload.get("synthetic"):
        raise HTTPException(422, "Select a built-in labeled demo dataset for this comparison.")
    records = collect_events(db, user.id, body.batch_id)
    try:
        result = benchmark.compare(records)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    result["report_base64"] = b64encode(benchmark.pdf_report(result)).decode("ascii")
    return result


@app.post("/api/models/train")
def train_route(body: TrainRequest, db: DB, user: Current):
    return train_model(db, user.id, body, collect_events(db, user.id, body.batch_id))


def list_owned(db, name, owner, limit, offset):
    return [view(row) for row in query(db, name, owner).offset(offset).limit(limit)]


@app.get("/api/models")
def list_models(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    return list_owned(db, "model_registry", user.id, limit, offset)


@app.get("/api/models/{id}")
def model_detail(id: int, db: DB, user: Current):
    return view(owned(db, "model_registry", user.id, id))


@app.get("/api/models/{id}/metrics")
def model_metrics(id: int, db: DB, user: Current):
    owned(db, "model_registry", user.id, id)
    row = query(db, "model_metrics", user.id, id).first()
    if not row:
        raise HTTPException(404, "Metrics unavailable")
    return row.payload


@app.post("/api/models/{id}/activate")
def activate(id: int, db: DB, user: Current):
    owned(db, "model_registry", user.id, id)
    for row in query(db, "model_registry", user.id):
        row.payload = row.payload | {"active": row.id == id}
    db.commit()
    return {"active": id}


def predict_batch(db, owner, records, model_id):
    if model_id is None:
        candidates = [row.id for row in query(db, "model_registry", owner) if row.payload["active"]]
        if not candidates:
            raise HTTPException(422, "Select or activate a trained model")
        model_id = candidates[-1]
    owned(db, "model_registry", owner, model_id)
    path = artifact_path(owner, model_id)
    if not path.exists():
        raise HTTPException(409, "Model artifact unavailable")
    predictions = [row | {"model_id": model_id} for row in analysis.predict(records, joblib.load(path))]
    save_event_results(db, owner, "predictions", predictions, [row["id"] for row in records])
    db.commit()
    return {"predicted": len(predictions)}


@app.post("/api/classification/predict")
def predict_route(body: PredictRequest, db: DB, user: Current):
    return predict_batch(db, user.id, collect_events(db, user.id, body.batch_id), body.model_id)


@app.get("/api/classification/results")
def prediction_results(db: DB, user: Current, batch_id: int | None = None, limit: PageSize = 100, offset: Offset = 0):
    return results(db, "predictions", user.id, batch_id, limit, offset)


def run_cluster(db, owner, records, body):
    try:
        rows, metrics = analysis.cluster(records, body.algorithm, body.k, body.eps, body.min_samples)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    from collections import Counter
    save_event_results(db, owner, "clusters", rows, [row["id"] for row in records])
    db.commit()
    return {"assigned": len(rows), "metrics": metrics, "sizes": dict(Counter(row["cluster"] for row in rows))}


@app.post("/api/clustering/run")
def cluster_route(body: ClusterRequest, db: DB, user: Current):
    return run_cluster(db, user.id, collect_events(db, user.id, body.batch_id), body)


@app.get("/api/clustering/results")
def cluster_results(db: DB, user: Current, batch_id: int | None = None, limit: PageSize = 100, offset: Offset = 0):
    return results(db, "clusters", user.id, batch_id, limit, offset)


def run_anomaly(db, owner, records, body):
    evaluation = {}
    try:
        if body.algorithm == "autoencoder":
            from .experiments import autoencoder, reconstruction_scores
            path = DATA / f"autoencoder-{owner}-{body.batch_id}.pt"
            with NamedTemporaryFile(dir=DATA, suffix=".pt", delete=False) as temporary_file:
                temporary = Path(temporary_file.name)
            try:
                evaluation = autoencoder(records, temporary)
                evaluation.pop("holdout_scores")
                rows = reconstruction_scores(records, temporary)
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        else:
            rows = analysis.anomalies(records, body.algorithm, body.fraction)
    except ImportError as exc:
        raise HTTPException(422, "Install the optional PyTorch environment to run the autoencoder") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    ids = [row["id"] for row in records]
    save_event_results(db, owner, "anomalies", rows, ids)
    indicators = [{"event_id": row["event_id"], "finding_type": "model_score",
                   "description": f"{body.algorithm} flagged this event at score {row['score']:.4g}",
                   "score": row["score"]} for row in rows if row["flagged"]]
    save_event_results(db, owner, "threat_indicators", indicators, ids)
    db.commit()
    output = {"scored": len(rows), "flagged": len(indicators)}
    by_id = {row["event_id"]: row for row in rows}
    truth = [row["ground_truth_label"] == "unusual" for row in records]
    labels = {row["ground_truth_label"] for row in records}
    if labels == {"normal", "unusual"} and body.algorithm != "autoencoder":
        output.update(roc_auc=analysis.roc_auc_score(truth, [by_id[i]["score"] for i in ids]),
                      average_precision=analysis.average_precision_score(truth, [by_id[i]["score"] for i in ids]))
    return output | evaluation


@app.post("/api/anomalies/detect")
def anomaly_route(body: AnomalyRequest, db: DB, user: Current):
    return run_anomaly(db, user.id, collect_events(db, user.id, body.batch_id), body)


@app.get("/api/anomalies/results")
def anomaly_results(db: DB, user: Current, batch_id: int | None = None, limit: PageSize = 100, offset: Offset = 0):
    return results(db, "anomalies", user.id, batch_id, limit, offset)


def run_correlation(db, owner, records, body):
    query(db, "correlation_groups", owner, body.batch_id).delete()
    groups = analysis.correlate(records, body.window_minutes, body.entity)
    for group in groups:
        row = add(db, "correlation_groups", owner, group | {"batch_id": body.batch_id}, body.batch_id)
        db.flush()
        for event_id in group["event_ids"]:
            add(db, "correlation_members", owner, {"event_id": event_id}, row.id)
    db.commit()
    expected = {row["id"] for row in records if row["ground_truth_incident_id"]}
    actual = {event_id for group in groups for event_id in group["event_ids"]}
    return {"groups": len(groups), "covered_events": len(actual),
            "labeled_event_precision": len(expected & actual) / len(actual) if expected and actual else None,
            "labeled_event_recall": len(expected & actual) / len(expected) if expected else None} | analysis.pairwise_metrics(records, groups)


@app.post("/api/correlation/run")
def correlation_route(body: CorrelationRequest, db: DB, user: Current):
    return run_correlation(db, user.id, collect_events(db, user.id, body.batch_id), body)


@app.get("/api/correlation/groups")
def groups(db: DB, user: Current, batch_id: int | None = None, limit: PageSize = 100, offset: Offset = 0):
    return [view(row) for row in query(db, "correlation_groups", user.id, batch_id).offset(offset).limit(limit)]


@app.get("/api/correlation/groups/{id}")
def group_detail(id: int, db: DB, user: Current):
    return view(owned(db, "correlation_groups", user.id, id))


@app.post("/api/investigations", status_code=201)
def create_case(body: InvestigationCreate, db: DB, user: Current):
    case = add(db, "investigations", user.id, body.model_dump() | {"status": "open", "notes": [], "created_at": now()})
    db.flush()
    audit(db, user.id, "investigation_created", investigation_id=case.id)
    db.commit()
    return view(case)


@app.get("/api/investigations")
def cases(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    return list_owned(db, "investigations", user.id, limit, offset)


@app.get("/api/investigations/{id}")
def case_detail(id: int, db: DB, user: Current):
    return view(owned(db, "investigations", user.id, id))


@app.patch("/api/investigations/{id}")
def edit_case(id: int, body: InvestigationPatch, db: DB, user: Current):
    row = owned(db, "investigations", user.id, id)
    row.payload = row.payload | body.model_dump(exclude_none=True) | {"updated_at": now()}
    db.commit()
    return view(row)


@app.post("/api/investigations/{id}/events")
def attach_events(id: int, body: EventLinks, db: DB, user: Current):
    owned(db, "investigations", user.id, id)
    seen = {row.payload["event_id"] for row in query(db, "investigation_events", user.id, id)}
    linked = 0
    for event_id in dict.fromkeys(body.event_ids):
        event = owned(db, "normalized_events", user.id, event_id)
        if event_id not in seen:
            raw = owned(db, "raw_logs", user.id, event.parent)
            add(db, "investigation_events", user.id,
                view(event) | {"event_id": event.id, "linked_at": now(), "raw_evidence": raw.payload["record"],
                               "predictions": [view(row) for row in query(db, "predictions", user.id, event.id)],
                               "anomalies": [view(row) for row in query(db, "anomalies", user.id, event.id)],
                               "correlation_ids": [row.id for row in query(db, "correlation_groups", user.id, event.payload["batch_id"])
                                                   if event.id in row.payload["event_ids"]]}, id)
            linked += 1
    db.commit()
    return {"linked": linked}


@app.post("/api/investigations/{id}/notes")
def add_note(id: int, body: Note, db: DB, user: Current):
    row = owned(db, "investigations", user.id, id)
    notes = [*row.payload["notes"], {"text": body.text, "created_at": now()}]
    row.payload = row.payload | {"notes": notes, "updated_at": now()}
    db.commit()
    return view(row)


def timeline_rows(db, owner, id):
    owned(db, "investigations", owner, id)
    return sorted((row.payload for row in query(db, "investigation_events", owner, id)),
                  key=lambda row: (row["timestamp"] is None, row["timestamp"] or "", row["event_id"]))


@app.get("/api/investigations/{id}/timeline")
def timeline(id: int, db: DB, user: Current):
    return timeline_rows(db, user.id, id)


@app.get("/api/explanations/{event_id}")
def explanations(event_id: int, db: DB, user: Current):
    record = owned(db, "normalized_events", user.id, event_id)
    evidence = view(record)
    output = {"evidence": evidence, "predictions": [], "anomaly_indicators": [], "correlations": []}
    for table, key in (("predictions", "predictions"), ("threat_indicators", "anomaly_indicators")):
        output[key] = [view(row) for row in query(db, table, user.id, event_id)]
    output["correlations"] = [view(row) for row in query(db, "correlation_groups", user.id, evidence["batch_id"])
                              if event_id in row.payload["event_ids"]]
    if output["predictions"]:
        model_id = output["predictions"][-1]["model_id"]
        metrics = query(db, "model_metrics", user.id, model_id).first()
        model_path = artifact_path(user.id, model_id)
        if model_path.exists():
            artifact = joblib.load(model_path)
            label = output["predictions"][-1]["label"]
            local = analysis.linear_contributions(evidence, artifact, label)
            if local is not None:
                output["local_logit_contributions"] = local
            reference = metrics.payload.get("linear_shap_reference") if metrics else None
            if reference:
                output["linear_shap"] = analysis.linear_shap(evidence, artifact, label, reference)
        if metrics:
            output["global_model_importance"] = metrics.payload.get("global_importance", [])
    return output


def csv_bytes(rows):
    stream = io.StringIO()
    keys = list(dict.fromkeys(key for row in rows for key in row))
    writer = csv.DictWriter(stream, fieldnames=keys)
    writer.writeheader()
    for row in rows:
        safe = {}
        for key, value in row.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(value)
            if isinstance(value, str) and (value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))):
                value = "'" + value
            safe[key] = value
        writer.writerow(safe)
    return stream.getvalue().encode("utf-8-sig")


def pdf_bytes(snapshot):
    stream = io.BytesIO()
    canvas = Canvas(stream)
    canvas.setTitle(f"CyberHunt AI | {snapshot['title']}")
    blue = "#0B3260"
    event_rows = snapshot["timeline"]
    ranked = [event for event in event_rows if any(item["flagged"] for item in event.get("anomalies", []))]
    sections = [
        ("Investigation overview", [snapshot["description"],
          f"Status: {snapshot['status']} | Severity: {snapshot.get('severity', 'unspecified')}",
          f"Linked events: {len(event_rows)} | Anomaly flags: {len(ranked)} | Analyst notes: {len(snapshot['notes'])}"]),
        ("Datasets", [f"#{item['id']} / {item['name']} / {item['rows']} original rows" +
                      (" / synthetic" if item.get("synthetic") else "")
                      for item in snapshot.get("datasets", [])]),
        ("Classification, anomaly and correlation outputs", [
            f"Event #{row['event_id']} | predictions: " +
            (", ".join(f"{item['label']} ({item['confidence']:.1%})" for item in row.get("predictions", [])) or "unavailable") +
            " | anomaly scores: " +
            (", ".join(f"{item['algorithm']} {item['score']:.4g}" for item in row.get("anomalies", [])) or "unavailable") +
            f" | linked group IDs: {row.get('correlation_ids', [])}"
            for row in event_rows
        ]),
        ("Evidence timeline", [
            f"Event #{row['event_id']} | {row['timestamp'] or 'Timestamp unavailable'} | "
            f"{row['event_type'] or 'Unknown category'} | {row['source_ip'] or '?'} to {row['destination_ip'] or '?'} | "
            f"raw record #{row['raw_log_reference']} | {row['message'] or ''}" for row in event_rows
        ]),
        ("Analyst notes", [f"{note['created_at']} | {note['text']}" for note in snapshot["notes"]]),
        ("Recorded model evaluation", [
            f"Model #{result['model_id']} | test rows {result['test_rows']} | accuracy {result['accuracy']:.3f} | "
            f"macro F1 {result['macro_f1']:.3f} | {result['split']}" for result in snapshot.get("evaluations", [])
        ]),
        ("Interpretation", ["Review linked source evidence before recording a confirmed finding. "
                            "Predictions, anomaly scores and associations are model or rule outputs. "
                            "The report reflects the evidence and notes captured in this case."]),
    ]

    def footer():
        canvas.setFillColor(blue)
        canvas.setFont("Helvetica", 9)
        canvas.drawString(48, 36, f"CyberHunt AI  /  Investigation #{snapshot['id']}")
        canvas.drawRightString(545, 36, str(canvas.getPageNumber()))

    canvas.setFillColor(blue)
    canvas.setFont("Helvetica-Bold", 26)
    canvas.drawString(48, 725, "CyberHunt AI")
    canvas.setFont("Helvetica", 16)
    for index, part in enumerate(simpleSplit(snapshot["title"], "Helvetica", 16, 495)):
        canvas.drawString(48, 675 - index * 23, part)
    canvas.setFont("Helvetica", 10)
    canvas.drawString(48, 550, f"Generated {snapshot.get('generated_at', snapshot['created_at'])}")
    footer()
    canvas.showPage()
    y = 780
    for heading, lines in sections:
        if y < 110:
            footer()
            canvas.showPage()
            y = 780
        canvas.setFillColor(blue)
        canvas.setFont("Helvetica-Bold", 13)
        canvas.drawString(48, y, heading)
        y -= 20
        for line in lines or ["No entries captured."]:
            for part in simpleSplit(line.replace("\n", " "), "Helvetica", 10, 495):
                if y < 60:
                    footer()
                    canvas.showPage()
                    y = 780
                canvas.setFillColor("#111827")
                canvas.setFont("Helvetica", 10)
                canvas.drawString(48, y, part)
                y -= 14
        y -= 12
    footer()
    canvas.save()
    return stream.getvalue()


@app.post("/api/reports/generate", status_code=201)
def generate_report(body: ReportRequest, db: DB, user: Current):
    case = owned(db, "investigations", user.id, body.investigation_id)
    records = timeline_rows(db, user.id, case.id)
    batch_ids = {event["batch_id"] for event in records}
    model_ids = {item["model_id"] for event in records for item in event.get("predictions", [])}
    datasets = [view(row) for row in query(db, "upload_batches", user.id)
                .filter(models["upload_batches"].id.in_(batch_ids))]
    evaluations = [{**row.payload, "model_id": row.parent}
                   for row in query(db, "model_metrics", user.id).filter(models["model_metrics"].parent.in_(model_ids))]
    snapshot = view(case) | {"timeline": records, "generated_at": now(), "datasets": datasets, "evaluations": evaluations}
    row = add(db, "reports", user.id, {"title": case.payload["title"], "format": body.format,
              "created_at": now(), "snapshot": snapshot}, case.id)
    db.commit()
    return {"id": row.id, "format": body.format}


@app.get("/api/reports")
def reports(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    return [{key: value for key, value in view(row).items() if key != "snapshot"}
            for row in query(db, "reports", user.id).offset(offset).limit(limit)]


@app.get("/api/reports/{id}/preview")
def preview_report(id: int, db: DB, user: Current):
    return owned(db, "reports", user.id, id).payload["snapshot"]


@app.get("/api/reports/{id}/download")
def download(id: int, db: DB, user: Current):
    report = owned(db, "reports", user.id, id).payload
    fmt, snapshot = report["format"], report["snapshot"]
    content, media = {
        "pdf": lambda: (pdf_bytes(snapshot), "application/pdf"),
        "csv": lambda: (csv_bytes(snapshot["timeline"]), "text/csv"),
        "json": lambda: (json.dumps(snapshot).encode(), "application/json"),
    }[fmt]()
    return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="investigation-{id}.{fmt}"'})


@app.delete("/api/reports/{id}")
def delete_report(id: int, db: DB, user: Current):
    db.delete(owned(db, "reports", user.id, id))
    db.commit()
    return {"deleted": id}


def metrics_for(db, owner):
    return {name: query(db, name, owner).count() for name in
            ("upload_batches", "normalized_events", "predictions", "clusters", "anomalies",
             "correlation_groups", "investigations", "reports", "model_registry")}


@app.get("/api/dashboard/metrics")
def dashboard_metrics(db: DB, user: Current):
    return metrics_for(db, user.id) | {
        "flagged_events": query(db, "anomalies", user.id).filter(models["anomalies"].payload["flagged"].as_boolean()).count(),
        "high_severity_events": batch_events(db, user.id).filter(models["normalized_events"].payload["severity"].as_string() == "high").count(),
        "critical_severity_events": batch_events(db, user.id).filter(models["normalized_events"].payload["severity"].as_string() == "critical").count(),
        "open_investigations": query(db, "investigations", user.id).filter(models["investigations"].payload["status"].as_string() == "open").count(),
    }


EXPORTS = {"security_events": "normalized_events", "classification_results": "predictions",
           "anomaly_results": "anomalies", "correlation_groups": "correlation_groups",
           "investigations": "investigations", "model_metrics": "model_metrics", "dashboard_summary": None}


@app.get("/api/exports/{dataset}")
def export(dataset: str, db: DB, user: Current):
    if dataset not in EXPORTS:
        raise HTTPException(404, "Unknown export")
    table = EXPORTS[dataset]
    rows = [view(row) | ({"model_id": row.parent} if table == "model_metrics" else {})
            for row in query(db, table, user.id)] if table else [metrics_for(db, user.id)]
    return Response(csv_bytes(rows), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{dataset}.csv"'})


def background_analysis(job_id, owner, batch_id):
    with Session(engine) as db:
        job = db.get(models["analysis_jobs"], job_id)
        if job is None:
            return
        job.payload = job.payload | {"state": "Running", "started_at": now()}
        db.commit()
        outputs, failures = {}, {}
        try:
            records = collect_events(db, owner, batch_id)
            algorithms = [
                ("features", lambda: generate_features(db, owner, records)),
                ("analytics", lambda: summarize(records)),
                ("classification", lambda: predict_batch(db, owner, records,
                 train_model(db, owner, TrainRequest(batch_id=batch_id), records)["id"])),
                ("clustering", lambda: run_cluster(db, owner, records, ClusterRequest(batch_id=batch_id))),
                ("anomalies", lambda: run_anomaly(db, owner, records, AnomalyRequest(batch_id=batch_id))),
                ("temporal", lambda: {"observed_hours": len(analysis.temporal(records))}),
                ("correlation", lambda: run_correlation(db, owner, records, CorrelationRequest(batch_id=batch_id))),
            ]
            for index, (name, execute) in enumerate(algorithms, 1):
                try:
                    outputs[name] = execute()
                except Exception as exc:
                    db.rollback()
                    failures[name] = exc.detail if isinstance(exc, HTTPException) else str(exc)
                job.payload = job.payload | {"progress": index / len(algorithms), "results": dict(outputs), "errors": dict(failures)}
                db.commit()
            state = "Partially Completed" if failures and outputs else "Failed" if failures else "Completed"
            job.payload = job.payload | {"state": state, "completed_at": now()}
        except Exception as exc:
            db.rollback()
            job.payload = job.payload | {"state": "Failed", "error": str(exc), "completed_at": now()}
        db.commit()


@app.post("/api/analysis/run-full", status_code=202)
def run_full(body: BatchRequest, tasks: BackgroundTasks, db: DB, user: Current):
    with job_submit_lock:
        owned(db, "upload_batches", user.id, body.batch_id)
        for row in query(db, "analysis_jobs", user.id, body.batch_id):
            if row.payload["state"] in {"Pending", "Running"}:
                raise HTTPException(409, "A job is already active for this batch")
        job = add(db, "analysis_jobs", user.id, {"batch_id": body.batch_id, "state": "Pending", "progress": 0,
                  "created_at": now()}, body.batch_id)
        db.commit()
    tasks.add_task(background_analysis, job.id, user.id, body.batch_id)
    return view(job)


@app.get("/api/jobs")
def jobs(db: DB, user: Current, limit: PageSize = 100, offset: Offset = 0):
    return list_owned(db, "analysis_jobs", user.id, limit, offset)


@app.get("/api/jobs/{id}")
def job_detail(id: int, db: DB, user: Current):
    return view(owned(db, "analysis_jobs", user.id, id))


@app.get("/api/settings")
def settings_get(db: DB, user: Current):
    row = query(db, "user_settings", user.id).first()
    return row.payload if row else Settings().model_dump()


@app.patch("/api/settings")
def settings_save(body: Settings, db: DB, user: Current):
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    try:
        ZoneInfo(body.timezone)
    except (ValueError, ZoneInfoNotFoundError):
        raise HTTPException(422, "Unknown IANA timezone")
    row = query(db, "user_settings", user.id).first()
    if row:
        row.payload = row.payload | body.model_dump(exclude_unset=True)
    else:
        row = add(db, "user_settings", user.id, body.model_dump())
    db.commit()
    return row.payload


@app.get("/api/nlp/similar/{event_id}")
def similar_messages(event_id: int, db: DB, user: Current):
    from .experiments import text_analysis
    target = owned(db, "normalized_events", user.id, event_id)
    if not target.payload["message"]:
        raise HTTPException(422, "This event has no message")
    candidates = [target, *(row for row in batch_events(db, user.id, target.payload["batch_id"])
                            .filter(models["normalized_events"].id != event_id).limit(2000) if row.payload["message"])]
    result = text_analysis([row.payload["message"] for row in candidates],
                           local_model=os.getenv("CYBERHUNT_LOCAL_EMBEDDING_MODEL"))
    for neighbor in result["neighbors"]:
        neighbor["event_id"] = candidates[neighbor.pop("index")].id
    return result
