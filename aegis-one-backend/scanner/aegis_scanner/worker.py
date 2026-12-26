"""The scan worker: python -m aegis_scanner.worker

It has no database access and sits on a network that can reach the internet but not our own systems.
Core checks the authorization, signs the job and puts it on a stream. This worker checks the signature,
the age and the scope once more, runs the scan and puts the result on another stream.
"""

import hashlib
import hmac
import json
import logging
import os
import signal
import threading
import time
from collections.abc import Callable
from typing import Any

import redis

from aegis_scanner import checks
from aegis_scanner.target import Refused, resolve

log = logging.getLogger("aegis.scanner")
JOBS, RESULTS, GROUP, STOPPED = "aegis:scan:jobs", "aegis:scan:results", "scanners", "aegis:scan:stopped"
MAX_AGE, MAX_RESULT = 600, 200_000


def sign(body: str, key: bytes) -> str:
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def perform(body: str, signature: str, key: bytes, stop: threading.Event | None = None, **scan: Any) -> dict[str, Any]:
    """Returns the outcome for Core. Never raises for a bad job or target."""
    if not hmac.compare_digest(sign(body, key), signature):
        return {"status": "refused", "error": "the job is not signed by Core"}
    job = json.loads(body)
    outcome = {"organization_id": job["organization_id"], "scan_id": job["scan_id"]}
    if not 0 <= time.time() - job["issued_at"] + 30 <= MAX_AGE + 30:
        return {**outcome, "status": "refused", "error": "the job is too old"}
    if job["authorization_expires_at"] <= time.time():
        return {**outcome, "status": "refused", "error": "the proof of ownership has expired"}
    try:
        find = scan.pop("find", resolve)
        target = find(job["host"], job["scope_kind"], job["scope_value"])
        result = checks.run(job["kind"], target, checks.Pace(min(float(job.get("rate", 5)), 10), stop), set(job.get("expected_ports", [])), **scan)
    except (Refused, ValueError) as exc:
        return {**outcome, "status": "refused", "error": str(exc)}
    except InterruptedError as exc:
        return {**outcome, "status": "failed", "error": str(exc)}
    except Exception:
        log.exception("scan %s failed", job["scan_id"])
        return {**outcome, "status": "failed", "error": "the scan could not be completed"}
    return {**outcome, "status": "completed", "result": result} if len(json.dumps(result)) <= MAX_RESULT else {**outcome, "status": "failed", "error": "the result is too large"}


class Worker:
    def __init__(self, client: redis.Redis, key: bytes, name: str = "scanner", run: Callable[..., dict[str, Any]] = perform) -> None:
        if len(key) < 32:
            raise ValueError("SCAN_SIGNING_KEY must be at least 32 bytes")
        self.redis, self.key, self.name, self.perform = client, key, name, run
        self.running = True
        try:
            client.xgroup_create(JOBS, GROUP, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def _watch(self, scan_id: str, stop: threading.Event, over: threading.Event) -> None:
        while not over.wait(0.5):
            if self.redis.sismember(STOPPED, scan_id):
                return stop.set()

    def step(self, block_ms: int = 5000) -> int:
        fresh = self.redis.xreadgroup(GROUP, self.name, {JOBS: ">"}, count=1, block=block_ms) or []
        for message_id, fields in [m for _, items in fresh for m in items]:
            # Acknowledged first: after a crash the scan is missing, which Core notices. It must never run twice unasked.
            self.redis.pipeline().xack(JOBS, GROUP, message_id).xdel(JOBS, message_id).execute()
            body, stop, over = fields.get("job", "{}"), threading.Event(), threading.Event()
            try:
                scan_id = str(json.loads(body).get("scan_id", ""))
            except (ValueError, AttributeError):
                scan_id = ""
            watcher = threading.Thread(target=self._watch, args=(scan_id, stop, over), daemon=True)
            watcher.start()
            try:
                outcome = self.perform(body, fields.get("signature", ""), self.key, stop)
            finally:
                over.set()
                watcher.join()
            text = json.dumps(outcome)
            self.redis.xadd(RESULTS, {"result": text, "signature": sign(text, self.key)}, maxlen=10_000, approximate=True)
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
    worker = Worker(redis.from_url(os.environ["REDIS_URL"], decode_responses=True, socket_timeout=20), os.environ["SCAN_SIGNING_KEY"].encode(), os.uname().nodename)
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
