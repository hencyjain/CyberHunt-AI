"""Persistence and environment configuration."""
import os
from pathlib import Path

from sqlalchemy import JSON, Column, ForeignKey, Integer, String, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, declared_attr

DATA = Path(os.environ.get("CYBERHUNT_DATA", "data/runtime"))
DATA.mkdir(parents=True, exist_ok=True)
engine = create_engine(os.environ.get("DATABASE_URL", f"sqlite:///{DATA / 'cyberhunt.sqlite'}"))

if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def sqlite_settings(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = {"sqlite_autoincrement": True}
    id = Column(Integer, primary_key=True)
    email = Column(String(254), nullable=False, unique=True)
    password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="analyst")
    token_version = Column(Integer, nullable=False, default=0)


class OwnedRecord:
    id = Column(Integer, primary_key=True)
    owner = Column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    payload = Column(JSON, nullable=False)


TABLES = {
    "upload_batches": None, "raw_logs": "upload_batches",
    "normalized_events": "raw_logs", "event_features": "normalized_events",
    "predictions": "normalized_events", "clusters": "normalized_events",
    "anomalies": "normalized_events", "correlation_groups": "upload_batches",
    "correlation_members": "correlation_groups", "investigations": None,
    "investigation_events": "investigations", "threat_indicators": "normalized_events",
    "model_registry": "upload_batches", "model_metrics": "model_registry",
    "reports": "investigations", "audit_logs": None, "analysis_jobs": "upload_batches",
    "user_settings": None,
}
models = {}
for name, parent in TABLES.items():
    attributes = {"__tablename__": name, "__table_args__": {"sqlite_autoincrement": True}}
    if parent:
        attributes["parent"] = Column(ForeignKey(f"{parent}.id", ondelete="CASCADE"), nullable=False, index=True)
    models[name] = type(name.title().replace("_", ""), (OwnedRecord, Base), attributes)


def session():
    with Session(engine) as db:
        yield db


def query(db, name, owner, parent=None):
    model = models[name]
    statement = db.query(model).filter_by(owner=owner)
    if parent is not None:
        statement = statement.filter_by(parent=parent)
    return statement


def add(db, name, owner, payload, parent=None):
    values = dict(owner=owner, payload=payload)
    if parent is not None:
        values["parent"] = parent
    row = models[name](**values)
    db.add(row)
    return row


def view(row):
    return {**row.payload, "id": row.id}
