"""What an outsider can see. Each check opens few connections, sends one ordinary request at most,
never signs in, and never tries a weakness."""

import http.client
import re
import ssl
import threading
import time
import warnings
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.x509.oid import NameOID

from aegis_scanner.target import Target

# Common services only. This is an inventory of a customer's own system, not a search of every port.
PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb", 993: "imaps", 1433: "mssql", 2375: "docker", 3306: "mysql",
         3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-alt", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}
WEB, EXPIRY_DAYS, MAX_BODY = {80, 443}, 21, 64 * 1024


@dataclass(frozen=True)
class Check:
    code: str
    severity: str
    passed: bool
    detail: str


class Pace:
    """At most so many new connections a second to one target, and a stop that works at once."""

    def __init__(self, per_second: float = 5, stop: threading.Event | None = None) -> None:
        self.gap, self.next, self.stop = 1 / per_second, 0.0, stop or threading.Event()

    def wait(self) -> None:
        if self.stop.wait(max(0.0, self.next - time.monotonic())):
            raise InterruptedError("the scan was stopped")
        self.next = time.monotonic() + self.gap


def certificate(target: Target, port: int, pace: Pace, trust: ssl.SSLContext | None = None) -> tuple[dict[str, Any] | None, list[Check]]:
    pace.wait()
    problem = None
    try:
        with target.tls(port, trust) as s:
            der = s.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        problem = exc.verify_message
        look = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # reads the bad certificate; nothing is sent over this connection
        look.check_hostname, look.verify_mode = False, ssl.CERT_NONE
        pace.wait()
        with target.tls(port, look) as s:
            der = s.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None, []
    cert = x509.load_der_x509_certificate(der)
    expires = cert.not_valid_after_utc
    days = (expires - datetime.now(UTC)).days
    issuer = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) or cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    facts = {"issuer": issuer[0].value if issuer else "unknown", "expires_at": expires.isoformat(), "days_left": days, "problem": problem}
    detail = f"The certificate is not trusted: {problem}." if problem else f"The certificate expires in {days} days."
    return facts, [Check("tls_valid", "high", problem is None and days >= EXPIRY_DAYS, detail)]


def protocols(target: Target, port: int, pace: Pace) -> tuple[list[str], list[Check]]:
    accepted = []
    for version, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1"), (ssl.TLSVersion.TLSv1_2, "TLS 1.2"), (ssl.TLSVersion.TLSv1_3, "TLS 1.3")):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # only asks which versions are spoken
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = context.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            context.set_ciphers("ALL:@SECLEVEL=0")
        pace.wait()
        try:
            with target.tls(port, context):
                accepted.append(name)
        except (OSError, ssl.SSLError):
            continue
    if not accepted:
        return [], []
    old = [a for a in accepted if a in ("TLS 1.0", "TLS 1.1")]
    return accepted, [Check("tls_modern", "medium", not old, f"The server still accepts {' and '.join(old)}." if old else "Only modern TLS is accepted.")]


def headers(target: Target, port: int, pace: Pace, trust: ssl.SSLContext | None = None) -> tuple[dict[str, str], list[Check]]:
    """One GET for the start page. Redirects are recorded, not followed: they may leave the proven scope."""
    pace.wait()
    connection = http.client.HTTPSConnection(target.host, port, timeout=8)
    try:
        connection.sock = target.tls(port, trust, 8)
        connection.request("GET", "/", headers={"User-Agent": "AEGIS-ONE-Scanner/1.0 (+authorized by the owner)", "Accept": "text/html"})
        response = connection.getresponse()
        response.read(MAX_BODY)
        got = {k.lower(): re.sub(r"[^\x20-\x7e]", "", v)[:1000] for k, v in response.getheaders()[:100]}
    except (OSError, ssl.SSLError, http.client.HTTPException):
        return {}, []
    finally:
        connection.close()
    age = re.search(r"max-age=\"?(\d{1,12})", got.get("strict-transport-security", ""))
    long_enough, policy = bool(age and int(age[1]) >= 15_552_000), "content-security-policy" in got
    nosniff = got.get("x-content-type-options", "").strip().lower() == "nosniff"
    return got, [
        Check("hsts", "medium", long_enough, "Browsers are told to always use HTTPS." if long_enough else "Strict-Transport-Security is missing, or shorter than 180 days."),
        Check("csp", "medium", policy, "Content-Security-Policy is present." if policy else "Content-Security-Policy is missing."),
        Check("nosniff", "low", nosniff, "Browsers do not guess file types." if nosniff else "X-Content-Type-Options is missing."),
    ]


def services(target: Target, pace: Pace, expected: set[int], ports: dict[int, str] = PORTS) -> tuple[list[dict[str, Any]], list[Check]]:
    found = []
    for port, name in ports.items():
        pace.wait()
        try:
            with target.connect(port, 2):  # opened and closed again; nothing is sent
                found.append({"port": port, "name": name, "expected": port in expected | WEB})
        except (TimeoutError, OSError):
            continue
    extra = [f["name"] for f in found if not f["expected"]]
    return found, [Check("services", "high", not extra, f"Reachable from the internet but not expected: {', '.join(extra)}." if extra else "Only expected services are reachable.")]


def run(kind: str, target: Target, pace: Pace, expected: set[int] = frozenset(), port: int = 443, trust: ssl.SSLContext | None = None, ports: dict[int, str] = PORTS) -> dict[str, Any]:
    if kind == "tls":
        facts, a = certificate(target, port, pace, trust)
        spoken, b = protocols(target, port, pace)
        data, checks = {"certificate": facts, "protocols": spoken}, a + b
    elif kind == "http_headers":
        data, checks = headers(target, port, pace, trust)
        data = {"headers": data}
    elif kind == "services":
        data, checks = services(target, pace, set(expected), ports)
        data = {"services": data}
    else:
        raise ValueError(f"unknown scan: {kind}")
    return {"address": target.address, "data": data, "checks": [asdict(c) for c in checks]}
