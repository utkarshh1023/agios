"""Built-in detection rules.

A rule looks at one event, plus history through SQL windows that end at that event's own
timestamp. Judging by event time rather than arrival time means late or replayed logs
give the same answer as live ones.

No query here names an organization. PostgreSQL row-level security limits every one of them to
the organization of the current transaction, and the tests check that for each rule.
"""

import re
import uuid
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import accumulate, pairwise
from statistics import median
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from aegis.parsing import is_external
from aegis.store import Event


@dataclass(frozen=True)
class Param:
    name: str
    label: str
    default: Any
    kind: str = "int"  # int | text | list
    minimum: int | None = None
    maximum: int | None = None


@dataclass(frozen=True)
class Detection:
    entity: str
    title: str
    explanation: str
    techniques: list[str]
    event_ids: list[uuid.UUID]
    evidence: dict[str, Any] = field(default_factory=dict)
    severity: str | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity: str
    techniques: list[str]
    params: tuple[Param, ...]
    false_positives: str
    evaluate: Callable[[Session, Event, dict[str, Any]], Iterator[Detection]]

    def defaults(self) -> dict[str, Any]:
        return {p.name: p.default for p in self.params}


MAX_LINKED = 200


def _window(event: Event, minutes: int, *where: Any) -> Select:
    return (select(Event).where(Event.ts > event.ts - timedelta(minutes=minutes), Event.ts <= event.ts, *where)
            .order_by(Event.ts.desc(), Event.id.desc()).limit(MAX_LINKED))


def _is_login(event: Event, outcome: str) -> bool:
    return event.action == "login" and event.outcome == outcome


WINDOW = Param("window_minutes", "Time window (minutes)", 10, minimum=1, maximum=1440)


def brute_force(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (_is_login(e, "failure") and e.src_ip):
        return
    hits = db.scalars(_window(e, p["window_minutes"], Event.src_ip == e.src_ip, Event.action == "login",
                              Event.outcome == "failure")).all()
    if len(hits) >= p["threshold"]:
        users = sorted({h.username for h in hits if h.username})
        yield Detection(
            f"ip:{e.src_ip}", f"Brute-force sign-in attempts from {e.src_ip}",
            f"{e.src_ip} failed to sign in {len(hits)} times within {p['window_minutes']} minutes; the rule fires at "
            f"{p['threshold']}. Accounts tried: {len(users)}.",
            ["T1110.001"], [h.id for h in hits],
            {"failures": len(hits), "accounts_tried": users[:20]})


def repeated_failures(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (_is_login(e, "failure") and e.username):
        return
    hits = db.scalars(_window(e, p["window_minutes"], Event.username == e.username, Event.action == "login",
                              Event.outcome == "failure")).all()
    ips = sorted({h.src_ip for h in hits if h.src_ip})
    if len(hits) >= p["threshold"] and len(ips) >= p["min_sources"]:
        yield Detection(
            f"user:{e.username}", f"Repeated failed sign-ins for {e.username}",
            f"The account {e.username} failed to sign in {len(hits)} times from {len(ips)} different addresses within "
            f"{p['window_minutes']} minutes; the rule fires at {p['threshold']} failures from {p['min_sources']}.",
            ["T1110"], [h.id for h in hits], {"failures": len(hits), "source_ips": ips[:20]})


def password_spray(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (_is_login(e, "failure") and e.src_ip and e.username):
        return
    hits = db.scalars(_window(e, p["window_minutes"], Event.src_ip == e.src_ip, Event.action == "login",
                              Event.outcome == "failure")).all()
    users = sorted({h.username for h in hits if h.username})
    if len(users) >= p["distinct_accounts"]:
        yield Detection(
            f"ip:{e.src_ip}", f"Password spraying from {e.src_ip}",
            f"{e.src_ip} failed to sign in to {len(users)} different accounts within {p['window_minutes']} minutes; "
            f"the rule fires at {p['distinct_accounts']}.",
            ["T1110.003"], [h.id for h in hits], {"accounts_tried": users[:50]})


def success_after_failures(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (_is_login(e, "success") and e.src_ip):
        return
    hits = db.scalars(_window(e, p["window_minutes"], Event.src_ip == e.src_ip, Event.action == "login",
                              Event.outcome == "failure")).all()
    if len(hits) >= p["failures"]:
        yield Detection(
            f"ip:{e.src_ip}", f"Sign-in succeeded after failures: {e.username or 'unknown'} from {e.src_ip}",
            f"{e.src_ip} signed in as {e.username or 'an unknown user'} after {len(hits)} failures in the previous "
            f"{p['window_minutes']} minutes. A password may have been guessed.",
            ["T1110", "T1078"], [e.id, *(h.id for h in hits)], {"failures_before_success": len(hits)})


def suspicious_location(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (_is_login(e, "success") and e.username and e.src_country):
        return
    if e.src_country in {c.upper() for c in p["blocked_countries"]}:
        yield Detection(
            f"user:{e.username}|{e.src_country}", f"Sign-in from blocked country {e.src_country}: {e.username}",
            f"{e.username} signed in from {e.src_country}, which is on the blocked-country list.",
            ["T1078"], [e.id], {"country": e.src_country}, "critical")
        return
    history = dict(db.execute(
        select(Event.src_country, func.count()).where(
            Event.username == e.username, Event.action == "login", Event.outcome == "success",
            Event.src_country.is_not(None), Event.id != e.id, Event.ts <= e.ts,
            Event.ts > e.ts - timedelta(days=p["baseline_days"])).group_by(Event.src_country)).all())
    total = sum(history.values())
    if total >= p["min_history"] and e.src_country not in history:
        usual = ", ".join(sorted(history))
        yield Detection(
            f"user:{e.username}|{e.src_country}", f"First sign-in from {e.src_country}: {e.username}",
            f"{e.username} signed in from {e.src_country}. Their {total} sign-ins over the last {p['baseline_days']} "
            f"days all came from {usual}.",
            ["T1078"], [e.id], {"country": e.src_country, "usual_countries": sorted(history)})


def unusual_time(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (_is_login(e, "success") and e.username) or e.username in p["ignore_accounts"]:
        return
    local = e.ts.astimezone(ZoneInfo(p["timezone"]))
    start, end = p["start_hour"], p["end_hour"]
    in_hours = start <= local.hour < end if start < end else local.hour >= start or local.hour < end
    weekend = local.weekday() >= 5 and not p["weekends_normal"]
    if weekend or not in_hours:
        yield Detection(
            f"user:{e.username}", f"Out-of-hours sign-in: {e.username}",
            f"{e.username} signed in at {local:%a %d %b %H:%M} ({p['timezone']}). Normal hours are "
            f"{start:02d}:00 to {end:02d}:00{'' if p['weekends_normal'] else ', Monday to Friday'}.",
            ["T1078"], [e.id], {"local_time": local.isoformat()})


def port_scan(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (e.category == "network" and e.src_ip and e.dst_port):
        return
    ports, targets = db.execute(
        select(func.array_agg(func.distinct(Event.dst_port)), func.array_agg(func.distinct(Event.dst_ip))).where(
            Event.src_ip == e.src_ip, Event.category == "network", Event.dst_port.is_not(None),
            Event.ts > e.ts - timedelta(minutes=p["window_minutes"]), Event.ts <= e.ts)).one()
    if ports and len(ports) >= p["distinct_ports"]:
        hits = db.scalars(_window(e, p["window_minutes"], Event.src_ip == e.src_ip, Event.category == "network")).all()
        yield Detection(
            f"ip:{e.src_ip}", f"Port scan from {e.src_ip}",
            f"{e.src_ip} contacted {len(ports)} different ports within {p['window_minutes']} minutes; the rule fires "
            f"at {p['distinct_ports']}.",
            ["T1046"], [h.id for h in hits],
            {"ports": sorted(ports)[:60], "port_count": len(ports), "targets": [t for t in targets if t][:20]})


def privilege_escalation(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    who, where = e.username or "unknown user", e.host or "unknown host"
    if e.action == "group_member_added":
        group = str(e.attributes.get("group") or "")
        if group.lower() in {g.lower() for g in p["privileged_groups"]}:
            yield Detection(
                f"user:{who}@{where}", f"{who} added to privileged group {group}",
                f"{who} was added to {group} on {where}. Members of that group can take administrative control.",
                ["T1098"], [e.id], {"group": group, "actor": e.attributes.get("actor")})
    elif e.action == "sudo" and e.outcome == "failure":
        hits = db.scalars(_window(e, p["window_minutes"], Event.username == e.username, Event.action == "sudo",
                                  Event.outcome == "failure", Event.host == e.host)).all()
        if len(hits) >= p["denied_sudo"]:
            yield Detection(
                f"user:{who}@{where}", f"Denied sudo attempts by {who} on {where}",
                f"{who} was refused sudo {len(hits)} times on {where} within {p['window_minutes']} minutes; the rule "
                f"fires at {p['denied_sudo']}.",
                ["T1548.003"], [h.id for h in hits], {"last_command": e.command})


# (pattern, what it is, technique, severity). Patterns describe behaviour, not a single tool version.
SUSPICIOUS: list[tuple[re.Pattern[str], str, str, str]] = [
    (re.compile(r"(powershell|pwsh)(\.exe)?\b.*\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}", re.I | re.S),
     "PowerShell ran an encoded command", "T1059.001", "high"),
    (re.compile(r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-\w*e", re.I),
     "A shell was connected to the network", "T1059.004", "critical"),
    (re.compile(r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I),
     "A downloaded script was piped straight into a shell", "T1105", "high"),
    (re.compile(r"\bcertutil(\.exe)?\b.*-urlcache|\bbitsadmin(\.exe)?\b.*/transfer", re.I),
     "A built-in Windows tool was used to download a file", "T1105", "high"),
    (re.compile(r"sekurlsa|mimikatz|comsvcs\.dll.*minidump|procdump(64)?(\.exe)?\b.*lsass", re.I),
     "Credentials may have been dumped from memory", "T1003.001", "critical"),
    (re.compile(r"vssadmin(\.exe)?\b.*delete\s+shadows|wbadmin(\.exe)?\b.*delete\s+catalog", re.I),
     "Backups or shadow copies were deleted", "T1490", "critical"),
]


def suspicious_process(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    where = e.host or "unknown host"
    if e.action == "log_cleared":
        yield Detection(f"host:{where}|T1685.005", f"Security log cleared on {where}",
                        f"{e.username or 'Someone'} cleared the Windows security log on {where}, which removes evidence.",
                        ["T1685.005"], [e.id], severity="high")
        return
    text = e.command or ""
    if not text or any(a.lower() in text.lower() for a in p["allowed_commands"]):
        return
    for pattern, meaning, tid, severity in SUSPICIOUS:
        if pattern.search(text):
            yield Detection(
                f"host:{where}|{tid}", f"{meaning} on {where}",
                f"{meaning}. {e.username or 'An unknown user'} ran it on {where}; the command matched a known "
                f"attack pattern.",
                [tid], [e.id], {"command": text[:1000], "process": e.process}, severity)
            return


def unusual_outbound(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (e.category == "network" and e.host and e.dst_ip and is_external(e.dst_ip)):
        return
    if e.dst_port in p["risky_ports"]:
        yield Detection(
            f"host:{e.host}|port", f"{e.host} connected out on port {e.dst_port}",
            f"{e.host} connected to {e.dst_ip} on port {e.dst_port}, which remote-control tools often use.",
            ["T1571"], [e.id], {"destination": e.dst_ip, "port": e.dst_port})
    if e.bytes_out:
        where = (Event.host == e.host, Event.dst_ip == e.dst_ip, Event.category == "network")
        total = db.scalar(select(func.coalesce(func.sum(Event.bytes_out), 0)).where(
            *where, Event.ts > e.ts - timedelta(minutes=p["window_minutes"]), Event.ts <= e.ts))
        if total >= p["megabytes"] * 1_000_000:
            hits = db.scalars(_window(e, p["window_minutes"], *where)).all()
            yield Detection(
                f"host:{e.host}|{e.dst_ip}", f"Large outbound transfer from {e.host}",
                f"{e.host} sent {total / 1_000_000:,.0f} MB to {e.dst_ip} within {p['window_minutes']} minutes; the "
                f"rule fires at {p['megabytes']:,} MB.",
                ["T1048"], [h.id for h in hits], {"destination": e.dst_ip, "bytes": int(total)})


class _Timeline:
    """What one account did over time, read once for each batch instead of once for each event."""

    def __init__(self, db: Session, e: Event, days: int, grain: int, *where: Any) -> None:
        slot = func.floor(func.extract("epoch", Event.ts) / grain) * grain
        rows = db.execute(select(slot, func.count(), func.coalesce(func.sum(Event.bytes_out), 0))
                          .where(*where, Event.ts > e.ts - timedelta(days=days)).group_by(slot).order_by(slot)).all()
        self.grain = grain
        self.times = [float(r[0]) for r in rows]
        self.sums = {"count": [0, *accumulate(int(r[1]) for r in rows)], "bytes": [0, *accumulate(int(r[2]) for r in rows)]}

    @classmethod
    def of(cls, db: Session, e: Event, days: int, grain: int, *where: Any) -> "_Timeline":
        # Events are judged in time order and the whole batch is already stored, so the first look covers the later ones.
        key = ("timeline", grain, e.username)
        if key not in db.info:
            db.info[key] = cls(db, e, days, grain, *where)
        return db.info[key]

    def usual(self, what: str, e: Event, width: int, days: int) -> tuple[float, list[float]]:
        """The sum for the period that ends now, and for each earlier period of the same length in which anything happened.
        Quiet periods are left out: an account used twice a week is compared with the times it was used."""
        end, sums = e.ts.timestamp() // self.grain * self.grain, self.sums[what]
        edges = [bisect_right(self.times, end - k * width) for k in range(days * 86_400 // width + 1)]
        return sums[edges[0]] - sums[edges[1]], [sums[a] - sums[b] for a, b in pairwise(edges[1:]) if a > b]

    def recent(self, e: Event, width: int) -> int:
        end = e.ts.timestamp() // self.grain * self.grain
        return self.sums["count"][bisect_right(self.times, end)] - self.sums["count"][bisect_right(self.times, end - width)]


def _above(now: float, past: list[float], smallest: float) -> tuple[float, float]:
    """How many spreads the value lies above the middle, and the middle. Median and median deviation, because one earlier
    attack in the history would pull an average up and hide the next one. The spread is never taken as less than a quarter
    of the middle, so that a very regular account does not alert over nothing."""
    middle = median(past)
    spread = max(1.4826 * median(abs(v - middle) for v in past), middle / 4, smallest)
    return (now - middle) / spread, middle


def signin_rate(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (e.action == "login" and e.username):
        return
    mine = (Event.username == e.username, Event.action == "login")
    line = _Timeline.of(db, e, p["baseline_days"], 1, *mine)
    if line.recent(e, 3600) < p["minimum"]:
        return  # cheap: most sign-ins end here
    now, past = line.usual("count", e, 3600, p["baseline_days"])
    if len(past) < p["min_history"]:
        return  # still learning this account
    score, middle = _above(now, past, 1)
    if score >= p["spreads"]:
        yield Detection(
            f"user:{e.username}", f"Unusually many sign-ins for {e.username}",
            f"{e.username} tried to sign in {now:.0f} times within an hour. In the {len(past)} earlier hours with sign-ins the middle "
            f"value was {middle:g}. This is {score:.0f} times the normal variation above it; the rule fires at {p['spreads']}.",
            ["T1110", "T1078"], [h.id for h in db.scalars(_window(e, 60, *mine))],
            {"sign_ins": int(now), "usual": middle, "score": round(score, 1), "hours_compared": len(past)})


DATA = ("file", "database", "storage", "data")


def unusual_data_access(db: Session, e: Event, p: dict[str, Any]) -> Iterator[Detection]:
    if not (e.category in DATA and e.username and e.outcome != "failure"):
        return
    mine = (Event.username == e.username, Event.category.in_(DATA), Event.outcome != "failure")
    line, found = _Timeline.of(db, e, p["baseline_days"], 60, *mine), []
    for name, what, unit, minimum, smallest in (("records", "count", 1, p["min_accesses"], 5), ("megabytes", "bytes", 1_000_000, p["min_megabytes"], 1)):
        now, past = line.usual(what, e, 86_400, p["baseline_days"])
        now, past = now / unit, [v / unit for v in past]
        if now < minimum or len(past) < p["min_history"]:
            continue
        score, middle = _above(now, past, smallest)
        if score >= p["spreads"]:
            found.append((name, now, middle, score, len(past)))
    if found:
        words = {"records": "opened files or records {:,.0f} times, usually {:,.0f}", "megabytes": "read {:,.0f} MB, usually {:,.0f} MB"}
        yield Detection(
            f"user:{e.username}", f"Unusual data access by {e.username}",
            f"Within one day {e.username} " + " and ".join(words[n].format(now, middle) for n, now, middle, *_ in found)
            + f". Compared with {found[0][4]} earlier days of use; the rule fires at {p['spreads']} times the normal variation.",
            ["T1213", "T1005"], [h.id for h in db.scalars(_window(e, 1440, *mine))],
            {n: {"now": round(now, 1), "usual": round(middle, 1), "score": round(score, 1)} for n, now, middle, score, _ in found}
            | {"days_compared": found[0][4]})


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("AUTH-001", "Brute-force sign-in", "One address fails to sign in many times in a short period.", "high",
         ["T1110.001"], (Param("threshold", "Failed sign-ins", 8, minimum=3, maximum=1000), WINDOW),
         "Shared office gateways, and scripts still using an expired password.", brute_force),
    Rule("AUTH-002", "Repeated failed authentication", "One account fails to sign in from several addresses.",
         "medium", ["T1110"],
         (Param("threshold", "Failed sign-ins", 6, minimum=3, maximum=1000),
          Param("min_sources", "Different addresses", 2, minimum=1, maximum=50),
          Param("window_minutes", "Time window (minutes)", 30, minimum=1, maximum=1440)),
         "A user who changed their password but not on every device.", repeated_failures),
    Rule("AUTH-003", "Password spraying", "One address tries many accounts.", "high", ["T1110.003"],
         (Param("distinct_accounts", "Different accounts", 6, minimum=3, maximum=500),
          Param("window_minutes", "Time window (minutes)", 30, minimum=1, maximum=1440)),
         "Shared terminals and VPN gateways.", password_spray),
    Rule("AUTH-004", "Sign-in after repeated failures", "An address signs in after failing several times.",
         "critical", ["T1110", "T1078"],
         (Param("failures", "Failures beforehand", 5, minimum=3, maximum=1000),
          Param("window_minutes", "Time window (minutes)", 30, minimum=1, maximum=1440)),
         "Someone who finally remembered their password.", success_after_failures),
    Rule("AUTH-005", "Suspicious sign-in location", "A user signs in from a country they have not used before.",
         "high", ["T1078"],
         (Param("baseline_days", "History to compare (days)", 30, minimum=1, maximum=365),
          Param("min_history", "Sign-ins needed first", 5, minimum=1, maximum=1000),
          Param("blocked_countries", "Always alert for these country codes", [], kind="list")),
         "Travel, and VPN exits in other countries.", suspicious_location),
    Rule("AUTH-006", "Unusual sign-in time", "A user signs in outside normal hours.", "low", ["T1078"],
         (Param("start_hour", "Day starts (hour)", 7, minimum=0, maximum=23),
          Param("end_hour", "Day ends (hour)", 21, minimum=0, maximum=23),
          Param("timezone", "Time zone", "UTC", kind="timezone"),
          Param("weekends_normal", "Weekends are normal (1 yes, 0 no)", 1, minimum=0, maximum=1),
          Param("ignore_accounts", "Accounts to ignore", [], kind="list")),
         "On-call staff and scheduled jobs.", unusual_time),
    Rule("AUTH-007", "Unusual sign-in rate", "An account signs in, or tries to, far more often than it usually does.", "medium",
         ["T1110", "T1078"],
         (Param("spreads", "How far above normal (times the usual variation)", 6, minimum=3, maximum=100),
          Param("minimum", "Never alert below this many in an hour", 10, minimum=3, maximum=10_000),
          Param("baseline_days", "History to compare (days)", 14, minimum=2, maximum=90),
          Param("min_history", "Hours with sign-ins needed first", 20, minimum=5, maximum=1000)),
         "A new script or device that signs in again and again.", signin_rate),
    Rule("DATA-001", "Unusual data access", "A user opens far more files or records, or reads far more data, than they usually do in a day.",
         "high", ["T1213", "T1005"],
         (Param("spreads", "How far above normal (times the usual variation)", 6, minimum=3, maximum=100),
          Param("min_accesses", "Never alert below this many in a day", 100, minimum=10, maximum=1_000_000),
          Param("min_megabytes", "Never alert below this much data in a day (MB)", 100, minimum=1, maximum=1_000_000),
          Param("baseline_days", "History to compare (days)", 30, minimum=5, maximum=90),
          Param("min_history", "Days of use needed first", 5, minimum=3, maximum=90)),
         "Month-end reports, migrations and backups run under a person's account.", unusual_data_access),
    Rule("NET-001", "Port scanning", "One address contacts many ports.", "medium", ["T1046"],
         (Param("distinct_ports", "Different ports", 15, minimum=5, maximum=5000),
          Param("window_minutes", "Time window (minutes)", 5, minimum=1, maximum=1440)),
         "Your own vulnerability scanners and monitoring tools.", port_scan),
    Rule("NET-002", "Unusual outbound traffic", "A host sends a lot of data out, or uses a risky port.", "high",
         ["T1048", "T1571"],
         (Param("megabytes", "Data sent to one address (MB)", 500, minimum=1, maximum=1_000_000),
          Param("window_minutes", "Time window (minutes)", 60, minimum=1, maximum=1440),
          Param("risky_ports", "Risky ports", [4444, 5555, 6667, 31337], kind="ports")),
         "Cloud backups and large uploads.", unusual_outbound),
    Rule("PRIV-001", "Privilege escalation", "Someone joins a privileged group or is repeatedly refused sudo.",
         "high", ["T1098", "T1548.003"],
         (Param("denied_sudo", "Refused sudo attempts", 3, minimum=1, maximum=100), WINDOW,
          Param("privileged_groups", "Privileged groups",
                ["sudo", "wheel", "root", "docker", "Administrators", "Domain Admins", "Enterprise Admins"],
                kind="list")),
         "Planned access changes by administrators.", privilege_escalation),
    Rule("PROC-001", "Suspicious process execution", "A command matches a known attack pattern.", "high",
         ["T1059.001", "T1059.004", "T1105", "T1003.001", "T1490", "T1685.005"],
         (Param("allowed_commands", "Ignore commands containing", [], kind="list"),),
         "Deployment tools that use encoded PowerShell or install scripts.", suspicious_process),
]}


def validate_params(rule: Rule, values: dict[str, Any]) -> dict[str, Any]:
    """Merge user changes over the defaults, rejecting unknown names and out-of-range values."""
    specs = {p.name: p for p in rule.params}
    if unknown := set(values) - set(specs):
        raise ValueError(f"Unknown setting: {', '.join(sorted(unknown))}")
    result = rule.defaults()
    for name, value in values.items():
        spec = specs[name]
        if spec.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int) or not spec.minimum <= value <= spec.maximum:
                raise ValueError(f"{spec.label} must be a whole number from {spec.minimum} to {spec.maximum}.")
        elif spec.kind == "timezone":
            try:
                ZoneInfo(str(value))
            except (KeyError, ValueError, OSError) as exc:
                raise ValueError(f"Unknown time zone: {value}") from exc
        elif spec.kind == "ports":
            if not isinstance(value, list) or not all(type(v) is int and 0 < v < 65536 for v in value):
                raise ValueError(f"{spec.label} must be a list of port numbers.")
        elif not isinstance(value, list) or len(value) > 200 or not all(
                isinstance(v, str) and 0 < len(v.strip()) <= 200 for v in value):
            raise ValueError(f"{spec.label} must be a list of text values.")
        result[name] = value
    return result
