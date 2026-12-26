import json
from datetime import UTC, datetime

import pytest

from aegis.parsing import ParseContext, ParseError, is_external, parse

RECEIVED = datetime(2026, 1, 3, 12, 0, tzinfo=UTC)
CTX = ParseContext(RECEIVED)


def linux(message, proc="sshd[812]", ts="Jan  3 11:59:01"):
    return parse("linux", f"{ts} web-01 {proc}: {message}", CTX)


def test_failed_ssh():
    e = linux("Failed password for invalid user admin from 203.0.113.5 port 50122 ssh2")
    assert (e.action, e.outcome, e.username, e.src_ip, e.host) == ("login", "failure", "admin", "203.0.113.5", "web-01")


def test_username_cannot_spoof_the_source_address():
    e = linux("Failed password for invalid user x from 10.0.0.1 port 1 ssh2 from 203.0.113.5 port 50122 ssh2")
    assert e.src_ip == "203.0.113.5"


def test_syslog_year_rolls_back_over_new_year():
    assert linux("x", ts="Dec 31 23:59:59").ts.year == 2025
    assert linux("x").ts.year == 2026


def test_source_timezone_applies_to_local_times():
    e = parse("linux", "Jan  3 11:59:01 h sshd: x", ParseContext(RECEIVED.replace(hour=23), "Asia/Kolkata"))
    assert e.ts.astimezone(UTC).hour == 6


def test_sudo_and_account_lines():
    e = linux("ravi : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /etc/shadow", "sudo")
    assert (e.action, e.outcome, e.command) == ("sudo", "success", "/bin/cat /etc/shadow")
    e = linux("ravi : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh", "sudo")
    assert e.outcome == "failure"
    e = linux("add 'ravi' to group 'sudo'", "usermod[9]")
    assert (e.action, e.attributes["group"]) == ("group_member_added", "sudo")


def test_firewall_line():
    e = linux("[12.5] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 DST=10.0.0.4 PROTO=TCP SPT=1 DPT=445", "kernel")
    assert (e.category, e.src_ip, e.dst_port, e.outcome) == ("network", "203.0.113.5", 445, "failure")


@pytest.mark.parametrize(("event_id", "data", "expected"), [
    (4625, {"TargetUserName": "ravi", "IpAddress": "::ffff:203.0.113.5", "LogonType": "10"}, ("login", "failure", "ravi")),
    (4624, {"TargetUserName": "WS01$", "LogonType": "3"}, ("service_logon", "success", "WS01$")),
    (4732, {"MemberName": "CN=ravi", "TargetUserName": "Administrators"}, ("group_member_added", "success", "CN=ravi")),
    (1102, {"SubjectUserName": "ravi"}, ("log_cleared", "success", "ravi")),
    (4688, {"SubjectUserName": "ravi", "CommandLine": "whoami"}, ("process_start", "success", "ravi")),
])
def test_windows_events(event_id, data, expected):
    e = parse("windows", {"Id": event_id, "TimeCreated": "2026-01-03T10:00:00.1234567Z", "MachineName": "ws",
                          "EventData": data}, CTX)
    assert (e.action, e.outcome, e.username) == expected
    assert e.message and "Windows event" not in e.message


def test_windows_mapped_ipv4():
    e = parse("windows", {"Id": 4625, "TimeCreated": "2026-01-03T10:00:00Z",
                          "EventData": {"IpAddress": "::ffff:203.0.113.5"}}, CTX)
    assert e.src_ip == "203.0.113.5"


def test_json_nested_and_flat_fields():
    e = parse("json", {"@timestamp": "2026-01-03T10:00:00Z", "event": {"category": "authentication", "action": "login",
              "outcome": "denied"}, "source": {"ip": "203.0.113.5"}, "user.name": "ravi", "shop": "42"}, CTX)
    assert (e.outcome, e.src_ip, e.username, e.attributes) == ("failure", "203.0.113.5", "ravi", {"shop": "42"})


def test_access_log_and_app_log():
    e = parse("app", '203.0.113.5 - ravi [03/Jan/2026:10:00:00 +0000] "GET /x HTTP/1.1" 503 12', CTX)
    assert (e.category, e.severity, e.username) == ("web", "medium", "ravi")
    e = parse("app", '2026-01-03 10:00:00,123 ERROR login failed user=ravi src_ip=203.0.113.5 action=login outcome=failure', CTX)
    assert (e.action, e.outcome, e.username, e.severity) == ("login", "failure", "ravi", "medium")


def test_wazuh_alert():
    e = parse("wazuh", {"timestamp": "2026-01-03T10:00:00.000+0000", "agent": {"name": "web-01"}, "rule": {
        "id": "5712", "level": 10, "description": "sshd brute force", "groups": ["authentication_failures"]},
        "data": {"srcip": "203.0.113.5", "srcuser": "root"}}, CTX)
    assert (e.action, e.outcome, e.severity, e.host) == ("login", "failure", "medium", "web-01")


def test_future_timestamps_are_pulled_back():
    e = parse("json", {"timestamp": "2027-01-01T00:00:00Z"}, CTX)
    assert e.ts == RECEIVED and "reported_time" in e.attributes


def test_control_characters_and_length():
    e = parse("json", {"timestamp": "2026-01-03T10:00:00Z", "user": "a\x00b\x1b[31m", "message": "m" * 50_000}, CTX)
    assert e.username == "ab[31m" and len(e.message) == 8000


@pytest.mark.parametrize(("kind", "record"), [
    ("linux", "not syslog"), ("json", "{"), ("json", "[1]"), ("json", {"a": 1}), ("json", {"timestamp": "soon"}),
    ("json", {"timestamp": True}), ("json", {"timestamp": 1e300}), ("windows", {"Id": "x"}), ("windows", {"Id": 4625, "EventData": [1]}),
    ("wazuh", {"rule": 1}), ("app", "hello"), ("json", "[" * 100_000), ("windows", {}), ("linux", {"message": None}),
])
def test_bad_records_raise_parse_error(kind, record):
    with pytest.raises(ParseError):
        parse(kind, record, CTX)


def test_bad_values_are_dropped_not_fatal():
    e = parse("json", {"timestamp": 1767434400, "src_ip": "999.1.1.1", "dst_port": "99999", "bytes_out": "-5",
                       "country": "Atlantis"}, CTX)
    assert (e.src_ip, e.dst_port, e.bytes_out, e.src_country) == (None, None, None, None)


def test_string_json():
    assert parse("json", json.dumps({"timestamp": "2026-01-03T10:00:00Z", "msg": "hi"}), CTX).message == "hi"


def test_external_addresses():
    assert is_external("203.0.113.5") and is_external("2606:4700::1111")
    assert not any(map(is_external, ("10.1.1.1", "192.168.0.1", "127.0.0.1", "fe80::1", "100.64.0.1")))
