"""Everything here talks to servers started on this machine. Nothing leaves it."""

import http.server
import json
import socket
import ssl
import subprocess
import threading
import time

import pytest
import redis
import trustme

from aegis_scanner import checks
from aegis_scanner.checks import Pace
from aegis_scanner.target import Refused, Target, owns, public, resolve
from aegis_scanner.worker import JOBS, RESULTS, STOPPED, Worker, perform, sign

KEY = b"k" * 32
FAST = Pace(10_000)


@pytest.mark.parametrize("address", ["10.0.0.1", "172.16.5.5", "192.168.1.1", "127.0.0.1", "0.0.0.0", "169.254.169.254", "100.64.0.1", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "2002:a00:1::", "64:ff9b::a00:1"])
def test_internal_addresses_are_never_contacted(address):
    assert not public(address)
    with pytest.raises(Refused, match="not a public address"):
        resolve("www.a.example", "domain", "a.example", lambda _: [address])


def test_one_bad_address_among_good_ones_is_enough_to_refuse():
    assert public("8.8.8.8") and public("2606:4700::1111")
    with pytest.raises(Refused):
        resolve("www.a.example", "domain", "a.example", lambda _: ["8.8.8.8", "10.0.0.1"])


@pytest.mark.parametrize(("host", "kind", "scope"), [("evil-a.example", "domain", "a.example"), ("a.example.evil.example", "domain", "a.example"), ("8.8.8.8", "cidr", "8.8.4.0/24"), ("b.example", "domain", "a.example")])
def test_a_host_outside_the_scope_is_refused(host, kind, scope):
    with pytest.raises(Refused, match="outside the proven"):
        resolve(host, kind, scope, lambda _: ["8.8.8.8"])


def test_the_name_is_looked_up_once():
    """A DNS answer that changes after the check must have no effect."""
    answers = iter([["8.8.8.8"], ["127.0.0.1"]])
    target = resolve("WWW.A.example.", "domain", "a.example", lambda _: next(answers))
    assert target == Target("www.a.example", "8.8.8.8") and next(answers) == ["127.0.0.1"]


def test_ownership_needs_the_exact_record():
    assert owns("a.example", "aegis-verify=1", lambda _: ["v=spf1", "aegis-verify=1"])
    assert not owns("a.example", "aegis-verify=1", lambda _: ["aegis-verify=12"])
    assert not owns("a.example", "", lambda _: [""])


class Site(http.server.BaseHTTPRequestHandler):
    extra: dict[str, str] = {}
    seen: list[str] = []

    def do_GET(self):
        Site.seen.append(self.path)
        self.send_response(302 if "Location" in self.extra else 200)
        for k, v in self.extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *_):
        pass


@pytest.fixture
def site():
    """A web server with a certificate for www.a.example. site(headers, days) returns (port, trust)."""
    servers, ca = [], trustme.CA()

    def start(headers=None, days=90, old_tls=False):
        from datetime import UTC, datetime, timedelta
        Site.extra, Site.seen = headers or {}, []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ca.issue_cert("www.a.example", not_after=datetime.now(UTC) + timedelta(days=days, hours=1)).configure_cert(context)
        if old_tls:
            context.set_ciphers("ALL:@SECLEVEL=0")
            context.minimum_version = ssl.TLSVersion.TLSv1
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        trust = ssl.create_default_context()
        ca.configure_trust(trust)
        return server.server_port, trust
    yield start
    for s in servers:
        s.shutdown()


HERE = Target("www.a.example", "127.0.0.1")
GOOD = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff"}


def results(outcome):
    return {c["code"]: c["passed"] for c in outcome["checks"]}


def test_a_good_site_passes(site):
    port, trust = site(GOOD)
    assert results(checks.run("http_headers", HERE, FAST, port=port, trust=trust)) == {"hsts": True, "csp": True, "nosniff": True}
    tls = checks.run("tls", HERE, FAST, port=port, trust=trust)
    assert results(tls) == {"tls_valid": True, "tls_modern": True} and tls["data"]["protocols"] == ["TLS 1.2", "TLS 1.3"]
    assert Site.seen == ["/"]  # one request in total


def test_missing_and_weak_headers_fail(site):
    port, trust = site({"Strict-Transport-Security": "max-age=60"})
    assert results(checks.run("http_headers", HERE, FAST, port=port, trust=trust)) == {"hsts": False, "csp": False, "nosniff": False}


def test_a_certificate_that_expires_soon_fails(site):
    port, trust = site(days=9)
    out = checks.run("tls", HERE, FAST, port=port, trust=trust)
    assert not results(out)["tls_valid"] and out["data"]["certificate"]["days_left"] == 9


def test_an_untrusted_certificate_fails_with_a_reason(site):
    port, _ = site()
    out = checks.run("tls", HERE, FAST, port=port)
    assert not results(out)["tls_valid"] and "not trusted" in out["checks"][0]["detail"]


def test_old_tls_is_found(site):
    port, trust = site(old_tls=True)
    out = checks.run("tls", HERE, FAST, port=port, trust=trust)
    if "TLS 1.0" not in out["data"]["protocols"] and "TLS 1.1" not in out["data"]["protocols"]:
        pytest.skip("this OpenSSL cannot speak old TLS")
    assert not results(out)["tls_modern"]


def test_redirects_are_not_followed(site):
    port, trust = site({"Location": "https://elsewhere.example/"})
    out = checks.run("http_headers", HERE, FAST, port=port, trust=trust)
    assert out["data"]["headers"]["location"] == "https://elsewhere.example/" and Site.seen == ["/"]


def test_unexpected_services_are_found_without_sending_anything():
    with socket.create_server(("127.0.0.1", 0)) as a, socket.create_server(("127.0.0.1", 0)) as b:
        ports = {a.getsockname()[1]: "postgresql", b.getsockname()[1]: "smtp", 1: "closed"}
        out = checks.run("services", HERE, FAST, {b.getsockname()[1]}, ports=ports)
        assert [(s["name"], s["expected"]) for s in out["data"]["services"]] == [("postgresql", False), ("smtp", True)]
        assert not results(out)["services"]
        peer, _ = a.accept()
        assert peer.recv(10) == b""


def test_a_silent_host_gives_no_false_results():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        assert checks.run("tls", HERE, FAST, port=port)["checks"] == [] == checks.run("http_headers", HERE, FAST, port=port)["checks"]


def test_connections_are_paced():
    pace, begin = Pace(20), time.monotonic()
    for _ in range(5):
        pace.wait()
    assert time.monotonic() - begin >= 0.19


def job(**changes):
    return json.dumps({"organization_id": "o", "scan_id": "s", "kind": "services", "host": "www.a.example", "scope_kind": "domain", "scope_value": "a.example", "issued_at": time.time(), "authorization_expires_at": time.time() + 999, "rate": 10, **changes})


def test_only_signed_current_and_authorized_jobs_run():
    called = []
    def find(*a):
        called.append(a)
        raise Refused("reached")
    assert perform(job(), "0" * 64, KEY, find=find)["error"] == "the job is not signed by Core"
    changed = job()
    assert perform(changed.replace("a.example", "b.example"), sign(changed, KEY), KEY, find=find)["status"] == "refused"
    for body, reason in ((job(issued_at=time.time() - 700), "too old"), (job(issued_at=time.time() + 100), "too old"), (job(authorization_expires_at=time.time() - 1), "expired")):
        assert reason in perform(body, sign(body, KEY), KEY, find=find)["error"]
    assert called == []
    body = job()
    assert perform(body, sign(body, KEY), KEY, find=find)["error"] == "reached" and len(called) == 1


@pytest.fixture(scope="module")
def queue():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen(["redis-server", "--port", str(port), "--save", "", "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL)
    client = redis.Redis(port=port, decode_responses=True)
    for _ in range(100):
        try:
            client.ping()
            break
        except redis.ConnectionError:
            time.sleep(0.05)
    yield client
    server.terminate()
    server.wait()


def test_the_worker_answers_with_a_signed_result_and_survives_rubbish(queue):
    worker = Worker(queue, KEY)
    for fields in ({"job": "not json", "signature": "x"}, {"other": "x"}, {"job": job(host="10.0.0.1", scope_kind="cidr", scope_value="10.0.0.0/8"), "signature": ""}):
        if not fields.get("signature"):
            fields["signature"] = sign(fields.get("job", ""), KEY)
        queue.xadd(JOBS, fields)
    for _ in range(3):
        worker.step(block_ms=50)
    out = [f for _, f in queue.xrange(RESULTS)]
    assert len(out) == 3 and all(sign(f["result"], KEY) == f["signature"] for f in out)
    assert "not a public address" in json.loads(out[2]["result"])["error"] and queue.xlen(JOBS) == 0


def test_a_running_scan_can_be_stopped(queue):
    def slow(body, signature, key, stop):
        return perform(body, signature, key, stop, find=lambda *_: Target("www.a.example", "127.0.0.1"), ports={p: "x" for p in range(1, 400)})
    worker, body = Worker(queue, KEY, run=slow), job(scan_id="stop-me")
    queue.xadd(JOBS, {"job": body, "signature": sign(body, KEY)})
    threading.Timer(0.3, lambda: queue.sadd(STOPPED, "stop-me")).start()
    begin = time.monotonic()
    worker.step(block_ms=50)
    assert time.monotonic() - begin < 5
    assert json.loads(queue.xrevrange(RESULTS, count=1)[0][1]["result"])["error"] == "the scan was stopped"


def test_a_short_key_is_refused(queue):
    with pytest.raises(ValueError):
        Worker(queue, b"short")
