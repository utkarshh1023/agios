"""The detection worker: python -m aegis.worker

Core puts batches of raw logs on Redis streams, one stream per shard, and every batch of one
organization goes to the same shard. One worker holds one shard, so rules see an organization's
events in order. More shards and more workers give more throughput.
"""

import hashlib
import json
import logging
import os
import signal
import socket
import time
import uuid
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import redis
from sqlalchemy import Engine, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from aegis import anomalies, detection
from aegis.parsing import ParseContext, ParseError, clean, parse
from aegis.signin_model import NAME, SignInModel
from aegis.store import Event, LogSource, Model, connect, tenant

log = logging.getLogger("aegis.worker")
GROUP, DEAD, NUDGE = "detectors", "aegis:dead", "aegis:detections"
MAX_TRIES, LEASE_SECONDS = 5, 30


def stream_for(organization_id: uuid.UUID | str, shards: int) -> str:
    return f"aegis:ingest:{zlib.crc32(str(organization_id).encode()) % shards}"


class Processor:
    """Turns one batch into stored events and findings, in one transaction."""

    def __init__(self, engine: Engine, model_dir: Path | None = None) -> None:
        self.engine, self.model_dir = engine, model_dir
        self._model: tuple[uuid.UUID, SignInModel] | None = None

    def _signin_model(self, db: Session) -> tuple[uuid.UUID, SignInModel] | None:
        """Only a model registered with its test results, and only the exact file that was tested."""
        row = db.scalar(select(Model).where(Model.name == NAME, Model.status.in_(("active", "shadow"))).limit(1))
        if row is None or self.model_dir is None:
            return None
        if self._model is None or self._model[0] != row.id:
            self._model = (row.id, SignInModel.load(self.model_dir / f"{row.name}-{row.version}.joblib", row.artifact_hash))
        return self._model

    def run(self, batch_id: str, organization_id: uuid.UUID, source_id: uuid.UUID, kind: str, records: list[Any],
            received_at: datetime) -> dict[str, Any]:
        with tenant(self.engine, organization_id) as db:
            source = db.get(LogSource, source_id)
            if source is None or not source.is_active:  # also when the source belongs to someone else: it is invisible
                return {"events": 0, "detections": 0, "anomalies": 0, "errors": [{"error": "unknown log source", "record": ""}]}
            context = ParseContext(received_at, source.timezone)
            rows, errors = [], []
            for index, record in enumerate(records):
                raw = record if isinstance(record, str) else json.dumps(record, ensure_ascii=False)
                try:
                    event = parse(kind, record, context)
                except ParseError as exc:
                    errors.append({"error": str(exc), "record": raw[:500]})
                    continue
                fields = event.model_dump(exclude={"severity"})
                # Stable across redelivery, so a crash between commit and acknowledgement cannot duplicate events.
                rows.append({**fields, "id": uuid.uuid4(), "organization_id": organization_id, "source_id": source_id, "source_kind": kind,
                             "dedupe_key": hashlib.sha256(f"{batch_id}:{index}".encode()).hexdigest(), "received_at": received_at,
                             "raw": clean(raw, 16000) or ""})
            events: list[Event] = []
            if rows:
                ids = db.scalars(insert(Event).values(rows).on_conflict_do_nothing().returning(Event.id)).all()
                events = list(db.scalars(select(Event).where(Event.id.in_(ids)).order_by(Event.ts, Event.id)))
            found = detection.evaluate(db, organization_id, events)
            model = self._signin_model(db)
            unusual = anomalies.find(db, organization_id, events, model[1], model[0], ZoneInfo(source.timezone)) if model else []
            return {"events": len(events), "detections": len(found), "anomalies": len(unusual), "errors": errors}


class Worker:
    def __init__(self, processor: Processor, client: redis.Redis, shard: int) -> None:
        self.processor, self.redis, self.shard = processor, client, shard
        self.stream, self.lease = f"aegis:ingest:{shard}", f"aegis:lease:{shard}"
        self.name = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.running = True

    def hold_lease(self) -> bool:
        """Two workers on one shard would judge events out of order, so only the holder works."""
        if self.redis.set(self.lease, self.name, nx=True, ex=LEASE_SECONDS):
            return True
        renew = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('expire', KEYS[1], ARGV[2]) end return 0"
        return bool(self.redis.eval(renew, 1, self.lease, self.name, LEASE_SECONDS))

    def setup(self) -> None:
        try:
            self.redis.xgroup_create(self.stream, GROUP, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def _done(self, message_id: str) -> None:
        self.redis.pipeline().xack(self.stream, GROUP, message_id).xdel(self.stream, message_id).execute()

    def _bury(self, organization_id: str, errors: list[dict[str, str]]) -> None:
        for error in errors:
            self.redis.xadd(DEAD, {"organization_id": organization_id, **error}, maxlen=10_000, approximate=True)

    def handle(self, message_id: str, fields: dict[str, str]) -> None:
        organization = fields.get("organization_id", "")
        try:
            args = (uuid.UUID(organization), uuid.UUID(fields["source_id"]), fields["kind"], json.loads(fields["records"]), datetime.fromisoformat(fields["received_at"]))
        except (KeyError, ValueError) as exc:  # can never succeed, so do not retry
            self._bury(organization, [{"error": f"malformed batch: {type(exc).__name__}", "record": ""}])
            return self._done(message_id)
        result = self.processor.run(f"{self.shard}:{message_id}", *args)
        self._bury(organization, result["errors"])
        if result["detections"] or result["anomalies"]:  # a hint only: Core also looks for new rows by itself
            self.redis.xadd(NUDGE, {"organization_id": organization}, maxlen=10_000, approximate=True)
        self._done(message_id)

    def step(self, block_ms: int = 2000, reclaim_ms: int = 30_000) -> int:
        if not self.hold_lease():
            time.sleep(block_ms / 1000)
            return 0
        _, unfinished, _ = self.redis.xautoclaim(self.stream, GROUP, self.name, min_idle_time=reclaim_ms, count=10)
        fresh = self.redis.xreadgroup(GROUP, self.name, {self.stream: ">"}, count=10, block=block_ms) or []
        messages = [m for m in unfinished if m[1]] + [m for _, items in fresh for m in items]
        for message_id, fields in messages:
            try:
                self.handle(message_id, fields)
            except (OperationalError, redis.ConnectionError):
                raise  # infrastructure is down; the batch stays pending and is retried
            except Exception:
                log.exception("batch %s failed", message_id)
                pending = self.redis.xpending_range(self.stream, GROUP, message_id, message_id, 1)
                if pending and pending[0]["times_delivered"] >= MAX_TRIES:
                    self._bury(fields.get("organization_id", ""), [{"error": "batch failed repeatedly", "record": fields.get("records", "")[:20_000]}])
                    self._done(message_id)
        return len(messages)

    def run(self) -> None:
        ready = False
        while self.running:
            try:
                if not ready:
                    self.setup()
                    ready = True
                    log.info("shard %s ready", self.shard)
                self.step()
            except (OperationalError, redis.RedisError) as exc:
                log.warning("dependency unavailable, retrying: %s", type(exc).__name__)
                ready = False
                time.sleep(3)

    def stop(self, *_: object) -> None:
        self.running = False


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    models = os.environ.get("MODEL_DIR")
    worker = Worker(Processor(connect(os.environ["DATABASE_URL"]), Path(models) if models else None),
                    redis.from_url(os.environ["REDIS_URL"], decode_responses=True, socket_timeout=20), int(os.environ.get("SHARD", "0")))
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
