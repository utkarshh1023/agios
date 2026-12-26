"""Tests run on a real PostgreSQL with the real migrations, as the real restricted role, and a real Redis.
Both are started here and thrown away. Needs PostgreSQL 16, pgvector and redis-server installed."""

import os
import re
import secrets
import shutil
import socket
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import redis
from sqlalchemy import create_engine, text

from aegis.store import connect
from aegis.worker import Processor

A, B = uuid.UUID("11111111-1111-1111-1111-111111111111"), uuid.UUID("22222222-2222-2222-2222-222222222222")
NOW = datetime.now(UTC).replace(microsecond=0)
RUN = Path(__file__).parents[2] / "database/tests/run.sh"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return str(s.getsockname()[1])


@pytest.fixture(scope="session")
def cluster():
    port = free_port()
    out = subprocess.run([str(RUN)], env={**os.environ, "KEEP": "1", "TEST_PGPORT": port}, capture_output=True, text=True, check=True).stdout
    host = re.search(r"PGHOST=(\S+)", out)[1]
    yield lambda role: f"postgresql+psycopg://{role}@/aegis_test?host={host}&port={port}"
    stop = ["/usr/lib/postgresql/16/bin/pg_ctl", "-D", f"{host}/data", "-m", "immediate", "stop"]
    subprocess.run(["runuser", "-u", "postgres", "--", *stop] if os.getuid() == 0 else stop, capture_output=True, check=False)
    shutil.rmtree(host, ignore_errors=True)


@pytest.fixture(scope="session")
def admin(cluster):
    return create_engine(cluster("postgres"))


@pytest.fixture(scope="session")
def engine(cluster):
    return connect(cluster("aegis_detect"))


@pytest.fixture
def sources(admin):
    """A clean slate, with one log source for each organization."""
    made = {org: uuid.uuid4() for org in (A, B)}
    with admin.begin() as c:
        c.execute(text("TRUNCATE security_events, detections, anomalies, detection_rules, detection_suppressions, log_sources, alerts CASCADE"))
        for org, source in made.items():
            c.execute(text("INSERT INTO log_sources (id, organization_id, name, kind, key_hash, key_prefix) VALUES (:i, :o, 'test', 'json', :h, 'x')"),
                      {"i": source, "o": org, "h": secrets.token_hex(32)})
    return made


@pytest.fixture
def processor(engine):
    return Processor(engine)


@pytest.fixture
def feed(processor, sources):
    def send(kind, records, org=A, batch=None):
        return processor.run(batch or secrets.token_hex(8), org, sources[org], kind, records, datetime.now(UTC))
    return send


@pytest.fixture
def fired(admin):
    """What the rules recorded: fired() gives rule codes, fired(full=True) gives rows."""
    def read(org=A, full=False):
        with admin.connect() as c:
            rows = c.execute(text("SELECT * FROM detections WHERE organization_id = :o ORDER BY detected_at, rule_code"), {"o": org}).mappings().all()
        return rows if full else sorted({r["rule_code"] for r in rows})
    return read


@pytest.fixture
def setting(admin):
    def save(code, enabled=True, severity="high", org=A, **parameters):
        with admin.begin() as c:
            c.execute(text("INSERT INTO detection_rules (organization_id, rule_code, enabled, severity, parameters) VALUES (:o, :c, :e, :s, cast(:p AS jsonb)) "
                           "ON CONFLICT (organization_id, rule_code) DO UPDATE SET enabled = :e, severity = :s, parameters = cast(:p AS jsonb)"),
                      {"o": org, "c": code, "e": enabled, "s": severity, "p": __import__("json").dumps(parameters)})
    return save


@pytest.fixture(scope="session")
def redis_server():
    port = free_port()
    server = subprocess.Popen(["redis-server", "--port", port, "--save", "", "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL)
    client = redis.Redis(port=int(port), decode_responses=True)
    for _ in range(100):
        try:
            client.ping()
            break
        except redis.ConnectionError:
            __import__("time").sleep(0.05)
    yield client
    server.terminate()
    server.wait()


@pytest.fixture
def queue(redis_server):
    redis_server.flushall()
    return redis_server


def at(minutes=0.0):
    return NOW + timedelta(minutes=minutes)


def signin(ok, minutes=0.0, user="ravi", ip="198.51.100.9", **extra):
    return {"timestamp": at(minutes).isoformat(), "category": "authentication", "action": "login", "outcome": "success" if ok else "failure",
            "user": user, "src_ip": ip, "host": "vpn", **extra}
