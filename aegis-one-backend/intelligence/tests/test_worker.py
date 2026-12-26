import json
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, ProgrammingError

from aegis.store import tenant
from aegis.worker import DEAD, GROUP, NUDGE, Worker, stream_for

from .conftest import A, B, signin


@pytest.fixture
def worker(processor, queue):
    w = Worker(processor, queue, 0)
    w.setup()
    return w


def put(queue, sources, items, org=A, source=None, **changes):
    fields = {"organization_id": str(org), "source_id": str(source or sources[org]), "kind": "json", "received_at": datetime.now(UTC).isoformat(), "records": json.dumps(items), **changes}
    return queue.xadd("aegis:ingest:0", fields)


def count(admin, table="security_events", org=A):
    with admin.connect() as c:
        return c.execute(text(f"SELECT count(*) FROM {table} WHERE organization_id = :o"), {"o": org}).scalar()


def test_a_batch_is_stored_judged_and_acknowledged(worker, queue, sources, admin):
    put(queue, sources, [signin(False, -8 + i) for i in range(9)])
    assert worker.step(block_ms=10) == 1
    assert count(admin) == 9 and count(admin, "detections") >= 1
    assert queue.xlen("aegis:ingest:0") == 0 and queue.xrange(NUDGE)[0][1] == {"organization_id": str(A)}


def test_a_crash_before_acknowledging_loses_and_repeats_nothing(worker, queue, sources, admin, processor, monkeypatch):
    put(queue, sources, [signin(False, -8 + i) for i in range(9)])
    monkeypatch.setattr(worker, "_done", lambda _: (_ for _ in ()).throw(SystemExit))
    with pytest.raises(SystemExit):
        worker.step(block_ms=10)
    queue.delete(worker.lease)
    second = Worker(processor, queue, 0)
    assert second.step(block_ms=10, reclaim_ms=0) == 1
    assert count(admin) == 9 and count(admin, "detections") == len({"AUTH-001"})
    assert queue.xpending("aegis:ingest:0", GROUP)["pending"] == 0


def test_unreadable_records_are_kept_apart(worker, queue, sources, admin):
    put(queue, sources, [signin(True), "not json", {"no": "time"}])
    worker.step(block_ms=10)
    assert count(admin) == 1
    assert [f["error"] for _, f in queue.xrange(DEAD)] == ["invalid JSON", "missing timestamp"]


@pytest.mark.parametrize("changes", [{"organization_id": "x"}, {"records": "{"}, {"received_at": "soon"}])
def test_a_malformed_batch_cannot_block_the_queue(worker, queue, sources, changes):
    put(queue, sources, [signin(True)], **changes)
    worker.step(block_ms=10)
    assert queue.xlen("aegis:ingest:0") == 0 and queue.xlen(DEAD) == 1


def test_a_source_of_another_organization_is_refused(worker, queue, sources, admin):
    put(queue, sources, [signin(True)], org=A, source=sources[B])
    worker.step(block_ms=10)
    assert count(admin, org=A) == count(admin, org=B) == 0
    assert queue.xrange(DEAD)[0][1]["error"] == "unknown log source"


def test_a_failing_batch_is_set_aside_after_five_tries(worker, queue, sources, monkeypatch):
    put(queue, sources, [signin(True)])
    monkeypatch.setattr(worker.processor, "run", lambda *_: 1 / 0)
    for _ in range(5):
        worker.step(block_ms=10, reclaim_ms=0)
    assert queue.xlen("aegis:ingest:0") == 0 and queue.xrange(DEAD)[-1][1]["error"] == "batch failed repeatedly"


def test_a_database_outage_keeps_the_batch(worker, queue, sources, monkeypatch):
    put(queue, sources, [signin(True)])
    monkeypatch.setattr(worker.processor, "run", lambda *_: (_ for _ in ()).throw(OperationalError("", {}, Exception())))
    with pytest.raises(OperationalError):
        worker.step(block_ms=10)
    assert queue.xlen("aegis:ingest:0") == 1


def test_only_one_worker_holds_a_shard(worker, queue, sources, processor):
    put(queue, sources, [signin(True)])
    assert worker.hold_lease()
    other = Worker(processor, queue, 0)
    assert other.step(block_ms=1) == 0 and queue.xlen("aegis:ingest:0") == 1
    assert worker.hold_lease()  # renewing works


def test_an_organization_always_goes_to_the_same_shard():
    assert stream_for(A, 8) == stream_for(str(A), 8)
    assert len({stream_for(uuid.uuid4(), 4) for _ in range(200)}) == 4


def test_the_tenant_setting_ends_with_the_transaction(engine, sources):
    with tenant(engine, A) as db:
        assert db.execute(text("SELECT count(*) FROM log_sources")).scalar() == 1
    with engine.connect() as c:  # the same pooled connection
        assert c.execute(text("SELECT count(*) FROM log_sources")).scalar() == 0


@pytest.mark.parametrize("statement", ["SELECT * FROM users", "SELECT * FROM incidents", "DELETE FROM security_events", "UPDATE detections SET title = ''"])
def test_a_taken_over_worker_cannot_reach_more(engine, sources, statement):
    with pytest.raises(ProgrammingError, match="permission denied"), tenant(engine, A) as db:
        db.execute(text(statement))
