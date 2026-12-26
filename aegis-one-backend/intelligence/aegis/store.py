"""The few tables this service may touch, and the one way to open a transaction.

The schema belongs to Flyway (backend/src/main/resources/db/migration). Nothing here creates tables.
The database role is aegis_detect: it can add events, detections and anomalies, and read settings.
"""

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from sqlalchemy import ARRAY, Engine, String, Uuid, create_engine, text
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSONB, list[uuid.UUID]: ARRAY(Uuid), list[str]: ARRAY(String)}


class Event(Base):
    """Attribute names follow the parsers; the first argument is the real column name."""

    __tablename__ = "security_events"

    organization_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column("occurred_at", primary_key=True)
    received_at: Mapped[datetime]
    dedupe_key: Mapped[str]
    source_id: Mapped[uuid.UUID | None]
    source_kind: Mapped[str]
    category: Mapped[str]
    action: Mapped[str]
    outcome: Mapped[str]
    host: Mapped[str | None]
    username: Mapped[str | None]
    src_ip: Mapped[str | None] = mapped_column("source_ip", INET)
    src_country: Mapped[str | None] = mapped_column("source_country")
    dst_ip: Mapped[str | None] = mapped_column("destination_ip", INET)
    dst_port: Mapped[int | None] = mapped_column("destination_port")
    process: Mapped[str | None]
    command: Mapped[str | None]
    bytes_out: Mapped[int | None]
    message: Mapped[str]
    raw: Mapped[str]
    attributes: Mapped[dict[str, Any]]


class LogSource(Base):
    __tablename__ = "log_sources"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    timezone: Mapped[str]
    is_active: Mapped[bool]


class RuleSetting(Base):
    __tablename__ = "detection_rules"
    organization_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    rule_code: Mapped[str] = mapped_column(primary_key=True)
    enabled: Mapped[bool]
    severity: Mapped[str]
    parameters: Mapped[dict[str, Any]]


class Suppression(Base):
    __tablename__ = "detection_suppressions"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    rule_code: Mapped[str]
    field: Mapped[str]
    value: Mapped[str]
    expires_at: Mapped[datetime | None]


class Model(Base):
    __tablename__ = "ml_models"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    name: Mapped[str]
    version: Mapped[str]
    status: Mapped[str]
    artifact_hash: Mapped[str]


class DetectionRow(Base):
    __tablename__ = "detections"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    organization_id: Mapped[uuid.UUID]
    rule_code: Mapped[str]
    entity: Mapped[str]
    severity: Mapped[str]
    title: Mapped[str]
    explanation: Mapped[str]
    techniques: Mapped[list[str]]
    evidence: Mapped[dict[str, Any]]
    event_ids: Mapped[list[uuid.UUID]]


class AnomalyRow(Base):
    __tablename__ = "anomalies"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    organization_id: Mapped[uuid.UUID]
    model_id: Mapped[uuid.UUID]
    entity: Mapped[str]
    score: Mapped[float]
    uncertainty: Mapped[str]
    contributions: Mapped[list[Any]] = mapped_column(JSONB)
    context: Mapped[dict[str, Any]]
    next_steps: Mapped[list[str]]
    event_ids: Mapped[list[uuid.UUID]]


def connect(url: str) -> Engine:
    return create_engine(url, pool_pre_ping=True, pool_size=4, native_inet_types=False)  # addresses as text, like the parsers


@contextmanager
def tenant(engine: Engine, organization_id: uuid.UUID) -> Iterator[Session]:
    """One transaction for one organization. The setting ends with the transaction, so a pooled
    connection can never carry it over to the next organization."""
    with Session(engine, expire_on_commit=False) as session, session.begin():
        session.execute(text("SELECT set_config('app.organization_id', :id, true)"), {"id": str(organization_id)})
        yield session
