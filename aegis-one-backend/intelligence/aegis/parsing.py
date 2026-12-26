"""Turn raw log records into one normalized shape.

Every parser takes a record (text line or JSON object) and a ParseContext and returns a
NormalizedEvent, or raises ParseError. Log content is attacker-controlled: nothing here
evaluates it, and every field is length-limited and stripped of control characters.
"""

import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from pydantic import BaseModel, Field, field_validator

SEVERITIES = ("info", "low", "medium", "high", "critical")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class ParseContext:
    received_at: datetime
    timezone: str = "UTC"


def clean(value: Any, limit: int = 255) -> str | None:
    if value is None:
        return None
    text = _CONTROL.sub("", str(value)).strip()
    return text[:limit] or None


def valid_ip(value: Any) -> str | None:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
    "224.0.0.0/4", "255.255.255.255/32", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8")]


def is_external(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return not any(address in network for network in _INTERNAL if network.version == address.version)


class NormalizedEvent(BaseModel):
    ts: datetime
    category: str = "application"
    action: str = "log"
    outcome: str = "unknown"
    severity: str = "info"
    host: str | None = None
    username: str | None = None
    src_ip: str | None = None
    src_country: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    process: str | None = None
    command: str | None = None
    bytes_out: int | None = None
    message: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("host", "username", "process", mode="before")
    @classmethod
    def _short(cls, v: Any) -> str | None:
        return clean(v)

    @field_validator("command", "message", mode="before")
    @classmethod
    def _long(cls, v: Any) -> str | None:
        return clean(v, 8000) or ("" if v is not None else None)

    @field_validator("category", "action", mode="before")
    @classmethod
    def _slug(cls, v: Any) -> str:
        return re.sub(r"[^a-z0-9_]+", "_", str(v).lower()).strip("_")[:24] or "log"

    @field_validator("outcome", mode="before")
    @classmethod
    def _outcome(cls, v: Any) -> str:
        v = str(v).lower()
        if v in {"success", "succeeded", "ok", "allowed", "allow"}:
            return "success"
        return "failure" if v in {"failure", "failed", "fail", "denied", "blocked", "deny"} else "unknown"

    @field_validator("severity", mode="before")
    @classmethod
    def _severity(cls, v: Any) -> str:
        aliases = {"warning": "medium", "warn": "medium", "error": "medium", "notice": "low", "fatal": "high",
                   "debug": "info", "informational": "info", "emergency": "critical", "alert": "high"}
        v = str(v).lower()
        v = aliases.get(v, v)
        return v if v in SEVERITIES else "info"

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _ip(cls, v: Any) -> str | None:
        return valid_ip(v) if v else None

    @field_validator("dst_port", mode="before")
    @classmethod
    def _port(cls, v: Any) -> int | None:
        return int(v) if v is not None and str(v).isdecimal() and 0 < int(v) < 65536 else None

    @field_validator("bytes_out", mode="before")
    @classmethod
    def _bytes(cls, v: Any) -> int | None:
        return int(v) if v is not None and str(v).isdecimal() and int(v) < 2**62 else None

    @field_validator("src_country", mode="before")
    @classmethod
    def _country(cls, v: Any) -> str | None:
        return str(v).upper() if v and re.fullmatch(r"[A-Za-z]{2}", str(v)) else None


def parse_time(value: Any, ctx: ParseContext) -> datetime:
    if isinstance(value, bool) or value in (None, ""):
        raise ParseError("missing timestamp")
    try:
        if isinstance(value, int | float) or re.fullmatch(r"\d{9,13}(\.\d+)?", str(value)):
            number = float(value)
            parsed = datetime.fromtimestamp(number / 1000 if number > 1e11 else number, UTC)
        else:
            text = str(value).strip().replace("Z", "+00:00")
            text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
            text = re.sub(r"(\.\d{6})\d+", r"\1", text)
            parsed = datetime.fromisoformat(text)
    except (ValueError, OverflowError, OSError) as exc:
        raise ParseError("unreadable timestamp") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=ZoneInfo(ctx.timezone))


def syslog_time(text: str, ctx: ParseContext) -> datetime:
    """RFC 3164 times carry no year: choose the latest year that is not in the future."""
    zone = ZoneInfo(ctx.timezone)
    now = ctx.received_at.astimezone(zone)
    for year in (now.year, now.year - 1, now.year - 2, now.year - 3):
        try:
            parsed = datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=zone)
        except ValueError:
            continue  # Feb 29 outside a leap year
        if parsed <= now + timedelta(days=1):
            return parsed
    raise ParseError("unreadable timestamp")


# --- Linux authentication log -------------------------------------------------------------

_SYSLOG = re.compile(
    r"^(?:<\d+>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$", re.S)

Rule = tuple[re.Pattern[str], Callable[[re.Match[str]], dict[str, Any]]]


def _login(outcome: str, **extra: Any) -> Callable[[re.Match[str]], dict[str, Any]]:
    return lambda m: {"category": "authentication", "action": "login", "outcome": outcome,
                      "severity": "low" if outcome == "failure" else "info", "username": m["user"],
                      "src_ip": m["ip"], **extra}


def _sudo_run(m: re.Match[str]) -> dict[str, Any]:
    return {"category": "privilege", "action": "sudo", "outcome": "success", "username": m["user"],
            "command": m["cmd"], "attributes": {"target_user": m["target"]}}


def _sudo_denied(m: re.Match[str]) -> dict[str, Any]:
    return {"category": "privilege", "action": "sudo", "outcome": "failure", "severity": "medium",
            "username": m["user"], "command": m["cmd"], "attributes": {"reason": m["why"]}}


def _ufw(m: re.Match[str]) -> dict[str, Any]:
    fields = dict(re.findall(r"(\w+)=(\S*)", m["kv"]))
    return {"category": "network", "action": "connection", "outcome": "failure", "severity": "low",
            "src_ip": fields.get("SRC"), "dst_ip": fields.get("DST"), "dst_port": fields.get("DPT"),
            "attributes": {"protocol": fields.get("PROTO", "")}}


# User names are greedy up to the LAST " from <ip> port", so a crafted name such as
# "root from 1.2.3.4" cannot spoof the source address.
_LINUX: list[Rule] = [
    (re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+"),
     _login("failure")),
    (re.compile(r"^Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>\S+) port \d+"), _login("success")),
    (re.compile(r"^(?P<user>\S+) : (?P<why>user NOT in sudoers|command not allowed|\d+ incorrect password attempts?)"
                r" ;.*COMMAND=(?P<cmd>.*)$"), _sudo_denied),
    (re.compile(r"^(?P<user>\S+) : .*USER=(?P<target>\S+) ;.*COMMAND=(?P<cmd>.*)$"), _sudo_run),
    (re.compile(r"^new user: name=(?P<user>[^,]+)"),
     lambda m: {"category": "account", "action": "user_created", "outcome": "success", "severity": "low",
                "username": m["user"]}),
    (re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"),
     lambda m: {"category": "account", "action": "group_member_added", "outcome": "success", "severity": "low",
                "username": m["user"], "attributes": {"group": m["group"]}}),
    (re.compile(r"^\((?P<user>[^)]+)\) CMD \((?P<cmd>.*)\)$"),
     lambda m: {"category": "process", "action": "process_start", "outcome": "success", "username": m["user"],
                "command": m["cmd"]}),
    (re.compile(r"\[UFW BLOCK\] (?P<kv>.*)$"), _ufw),
]


def parse_linux(record: Any, ctx: ParseContext) -> NormalizedEvent:
    line = record if isinstance(record, str) else str(record.get("message", ""))
    m = _SYSLOG.match(line.strip())
    if not m:
        raise ParseError("not a syslog line")
    ts = syslog_time(m["ts"], ctx) if m["ts"][0].isalpha() else parse_time(m["ts"], ctx)
    fields: dict[str, Any] = {"category": "system", "action": "log"}
    for pattern, build in _LINUX:
        if hit := pattern.search(m["msg"]):
            fields = build(hit)
            break
    return NormalizedEvent(ts=ts, host=m["host"], process=m["proc"], message=m["msg"], **fields)


# --- Windows event log --------------------------------------------------------------------

_LOGON_TYPES = {"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock", "10": "remote"}


_WINDOWS_TEXT = {
    4624: "Signed in", 4625: "Sign-in failed", 4688: "Process started", 4720: "Account created",
    4728: "Added to a security group", 4732: "Added to a security group", 4756: "Added to a security group",
    4740: "Account locked out", 1102: "Security log cleared by", 5156: "Connection allowed for"}


def parse_windows(record: Any, ctx: ParseContext) -> NormalizedEvent:
    """Accepts the JSON emitted by agent/aegis_agent.py (Get-WinEvent plus its EventData)."""
    if isinstance(record, str):
        record = _load_json(record)
    data = record.get("EventData") or {}
    if not isinstance(data, dict):
        raise ParseError("EventData must be an object")
    try:
        event_id = int(record.get("Id") or record.get("EventID"))
    except (TypeError, ValueError) as exc:
        raise ParseError("missing event id") from exc
    user, actor = data.get("TargetUserName"), data.get("SubjectUserName")
    fields: dict[str, Any] = {"category": "system", "action": "log", "username": user or actor}
    if event_id in (4624, 4625):
        ok = event_id == 4624
        fields = {"category": "authentication", "action": "login", "outcome": "success" if ok else "failure",
                  "severity": "info" if ok else "low", "username": user, "src_ip": data.get("IpAddress"),
                  "attributes": {"logon_type": _LOGON_TYPES.get(str(data.get("LogonType")), "other")}}
        if fields["attributes"]["logon_type"] == "service" or str(user or "").endswith("$"):
            fields["action"] = "service_logon"  # machine and service noise is not a person signing in
    elif event_id == 4688:
        fields = {"category": "process", "action": "process_start", "outcome": "success", "username": actor,
                  "process": data.get("NewProcessName"), "command": data.get("CommandLine"),
                  "attributes": {"parent": clean(data.get("ParentProcessName"))}}
    elif event_id == 4720:
        fields = {"category": "account", "action": "user_created", "outcome": "success", "severity": "low",
                  "username": user, "attributes": {"actor": clean(actor)}}
    elif event_id in (4728, 4732, 4756):
        fields = {"category": "account", "action": "group_member_added", "outcome": "success", "severity": "low",
                  "username": data.get("MemberName") or data.get("MemberSid"),
                  "attributes": {"group": clean(user), "actor": clean(actor)}}
    elif event_id == 4740:
        fields = {"category": "authentication", "action": "account_locked", "outcome": "failure",
                  "severity": "medium", "username": user}
    elif event_id == 1102:
        fields = {"category": "audit", "action": "log_cleared", "outcome": "success", "severity": "high",
                  "username": actor}
    elif event_id == 5156:
        fields = {"category": "network", "action": "connection", "outcome": "success",
                  "process": data.get("Application"), "src_ip": data.get("SourceAddress"),
                  "dst_ip": data.get("DestAddress"), "dst_port": data.get("DestPort")}
    fields.setdefault("attributes", {})["event_id"] = event_id
    who, what = fields.get("username") or "unknown user", _WINDOWS_TEXT.get(event_id)
    program = str(data.get("NewProcessName") or data.get("Application") or "").rsplit("\\", 1)[-1]
    summary = f"{what}: {program if event_id in (4688, 5156) else who}" if what else f"Windows event {event_id}"
    return NormalizedEvent(ts=parse_time(record.get("TimeCreated"), ctx), host=record.get("MachineName"),
                           message=record.get("Message") or summary, **fields)


# --- Structured JSON ----------------------------------------------------------------------

_ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("ts", "timestamp", "@timestamp", "time", "datetime"),
    "category": ("category", "event.category"),
    "action": ("action", "event.action"),
    "outcome": ("outcome", "event.outcome", "result", "status"),
    "severity": ("severity", "level", "log.level"),
    "host": ("host", "hostname", "host.name"),
    "username": ("username", "user", "user.name"),
    "src_ip": ("src_ip", "source_ip", "client_ip", "source.ip"),
    "src_country": ("src_country", "source.geo.country_iso_code", "country"),
    "dst_ip": ("dst_ip", "dest_ip", "destination.ip"),
    "dst_port": ("dst_port", "dest_port", "destination.port"),
    "process": ("process", "process.name"),
    "command": ("command", "process.command_line", "cmdline"),
    "bytes_out": ("bytes_out", "source.bytes"),
    "message": ("message", "msg"),
}


def _load_json(text: str) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ParseError("invalid JSON") from exc
    if not isinstance(value, dict):
        raise ParseError("expected a JSON object")
    return value


def _dig(record: dict[str, Any], path: str) -> Any:
    if path in record:
        return record[path]
    node: Any = record
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def parse_json(record: Any, ctx: ParseContext) -> NormalizedEvent:
    if isinstance(record, str):
        record = _load_json(record)
    fields: dict[str, Any] = {}
    for name, paths in _ALIASES.items():
        for path in paths:
            value = _dig(record, path)
            if value is not None and not isinstance(value, dict | list):
                fields[name] = value
                break
    fields["ts"] = parse_time(fields.get("ts"), ctx)
    known = {name for paths in _ALIASES.values() for p in paths for name in (p, p.split(".")[0])}
    extra = {k[:64]: clean(v, 500) for k, v in list(record.items())[:40]
             if k not in known and not isinstance(v, dict | list)}
    fields.setdefault("message", f"{fields.get('category', 'application')} {fields.get('action', 'log')}")
    return NormalizedEvent(attributes=extra, **fields)


# --- Application text logs ----------------------------------------------------------------

_ACCESS = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<code>\d{3}) (?P<size>\d+|-)')
_APP = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
                  r"\[?(?P<level>[A-Za-z]+)\]?\s+(?P<msg>.*)$", re.S)


def parse_app(record: Any, ctx: ParseContext) -> NormalizedEvent:
    """Common/combined access logs, and 'timestamp LEVEL message key=value' lines."""
    if isinstance(record, dict):
        return parse_json(record, ctx)
    if m := _ACCESS.match(record):
        try:
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError as exc:
            raise ParseError("unreadable timestamp") from exc
        code = int(m["code"])
        return NormalizedEvent(ts=ts, category="web", action="request", src_ip=m["ip"],
                               outcome="success" if code < 400 else "failure",
                               severity="medium" if code >= 500 else "info",
                               username=None if m["user"] == "-" else m["user"],
                               message=f"{m['req']} {code}", attributes={"status": code})
    if m := _APP.match(record):
        pairs = {k: v.strip('"') for k, v in re.findall(r'([\w.]+)=("[^"]*"|\S+)', m["msg"])}
        pairs.pop("ts", None)
        event = parse_json({**pairs, "timestamp": m["ts"].replace(",", "."), "message": m["msg"]}, ctx)
        event.severity = NormalizedEvent._severity(m["level"])
        return event
    raise ParseError("unrecognized application log line")


# --- Wazuh alerts -------------------------------------------------------------------------


def parse_wazuh(record: Any, ctx: ParseContext) -> NormalizedEvent:
    if isinstance(record, str):
        record = _load_json(record)
    rule, data = record.get("rule"), record.get("data") or {}
    if not isinstance(rule, dict) or not isinstance(data, dict):
        raise ParseError("not a Wazuh alert")
    groups = [str(g) for g in rule.get("groups") or []]
    level = int(rule["level"]) if str(rule.get("level")).isdecimal() else 0
    severity = "critical" if level >= 15 else "high" if level >= 12 else "medium" if level >= 7 else "low"
    fields: dict[str, Any] = {"category": "wazuh", "action": "log"}
    if "authentication_failed" in groups or "authentication_failures" in groups:
        fields = {"category": "authentication", "action": "login", "outcome": "failure"}
    elif "authentication_success" in groups:
        fields = {"category": "authentication", "action": "login", "outcome": "success"}
    return NormalizedEvent(
        ts=parse_time(record.get("timestamp"), ctx), severity=severity, host=_dig(record, "agent.name"),
        username=data.get("dstuser") or data.get("srcuser"), src_ip=data.get("srcip"), dst_ip=data.get("dstip"),
        dst_port=data.get("dstport"), src_country=None, message=rule.get("description") or "Wazuh alert",
        attributes={"wazuh_rule": clean(rule.get("id")), "wazuh_level": level, "groups": ",".join(groups)[:300]},
        **fields)


PARSERS: dict[str, Callable[[Any, ParseContext], NormalizedEvent]] = {
    "linux": parse_linux, "windows": parse_windows, "json": parse_json, "app": parse_app, "wazuh": parse_wazuh,
}


def parse(kind: str, record: Any, ctx: ParseContext) -> NormalizedEvent:
    try:
        event = PARSERS[kind](record, ctx)
    except ParseError:
        raise
    except (ValueError, TypeError, AttributeError, KeyError) as exc:
        raise ParseError(f"malformed {kind} record") from exc
    if event.ts > ctx.received_at + timedelta(minutes=5):
        event.attributes["reported_time"] = event.ts.isoformat()  # sender clock is ahead; keep both
        event.ts = ctx.received_at
    return event
