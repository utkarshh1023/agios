"""The cloud worker: python -m aegis_cloud.worker

It has no database access. Core signs an order for one account; this worker checks signature and age,
reads the settings and answers on another stream.
"""

import hashlib
import hmac
import json
import logging
import os
import signal
import time
from typing import Any

import redis

from aegis_cloud.checks import Assessment, NoAccess, connect

log = logging.getLogger("aegis.cloud")
JOBS, RESULTS, GROUP = "aegis:cloud:jobs", "aegis:cloud:results", "cloud"
MAX_AGE = 900


def sign(body: str, key: bytes) -> str:
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def perform(body: str, signature: str, key: bytes) -> dict[str, Any] | None:
    """The outcome for Core, or None for an order that Core did not write."""
    if not hmac.compare_digest(sign(body, key), signature):
        log.warning("an order without a valid signature was dropped")
        return None
    job = json.loads(body)
    outcome = {"organization_id": job["organization_id"], "account_id": job["account_id"]}
    if not -30 <= time.time() - job["issued_at"] <= MAX_AGE:
        return {**outcome, "status": "failed", "error": "The check waited too long. Start it again."}
    try:
        session, strict = connect(job["role_arn"], job["external_id"], job["account_ref"])
        return {**outcome, "status": "completed", "error": None, **Assessment(session, job["account_ref"], job["regions"], strict).run()}
    except NoAccess as exc:
        return {**outcome, "status": "failed", "error": str(exc)}
    except Exception:
        log.exception("the check of an account failed")
        return {**outcome, "status": "failed", "error": "The check could not be completed."}


class Worker:
    def __init__(self, client: redis.Redis, key: bytes, name: str = "cloud") -> None:
        if len(key) < 32:
            raise ValueError("CLOUD_SIGNING_KEY must be at least 32 bytes")
        self.redis, self.key, self.name, self.running = client, key, name, True
        try:
            client.xgroup_create(JOBS, GROUP, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def step(self, block_ms: int = 5000) -> int:
        fresh = self.redis.xreadgroup(GROUP, self.name, {JOBS: ">"}, count=1, block=block_ms) or []
        for message_id, fields in [m for _, items in fresh for m in items]:
            self.redis.pipeline().xack(JOBS, GROUP, message_id).xdel(JOBS, message_id).execute()
            outcome = perform(fields.get("job", ""), fields.get("signature", ""), self.key)
            if outcome:
                text = json.dumps(outcome, default=str)
                self.redis.xadd(RESULTS, {"result": text, "signature": sign(text, self.key)}, maxlen=1000, approximate=True)
        return len(fresh)

    def run(self) -> None:
        while self.running:
            try:
                self.step()
            except redis.RedisError as exc:
                log.warning("queue unavailable: %s", type(exc).__name__)
                time.sleep(3)

    def stop(self, *_: object) -> None:
        self.running = False


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    worker = Worker(redis.from_url(os.environ["REDIS_URL"], decode_responses=True, socket_timeout=20), os.environ["CLOUD_SIGNING_KEY"].encode(), os.uname().nodename)
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
