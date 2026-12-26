#!/usr/bin/env python3
"""AEGIS ONE log agent. One file, standard library only, Python 3.10 or newer.

Linux or any text log:   AEGIS_KEY=... python3 aegis_agent.py --url https://aegis.example.com --kind linux --file /var/log/auth.log
Windows event log:       set AEGIS_KEY=... & python aegis_agent.py --url https://aegis.example.com --kind windows

It only reads logs, and only sends them to --url. Position is saved after the server accepts a
batch, so a restart or an outage repeats nothing important and loses nothing.
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

BATCH = 500
# Sign-ins, processes, account and group changes, lockouts, and cleared logs.
WINDOWS_EVENTS = "4624,4625,4688,4720,4728,4732,4740,4756,1102"
POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ids = @(%(ids)s)
$filter = @{ LogName = 'Security'; Id = $ids; StartTime = (Get-Date).AddHours(-%(hours)d) }
try { $events = Get-WinEvent -FilterHashtable $filter -MaxEvents 20000 | Where-Object { $_.RecordId -gt %(after)d } | Sort-Object RecordId | Select-Object -First %(batch)d }
catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { exit 0 } else { throw } }
foreach ($e in $events) {
  $data = @{}
  foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { if ($d.Name) { $data[$d.Name] = [string]$d.'#text' } }
  @{ RecordId = $e.RecordId; Id = $e.Id; TimeCreated = $e.TimeCreated.ToUniversalTime().ToString('o'); MachineName = $e.MachineName; EventData = $data } | ConvertTo-Json -Compress -Depth 4
}
"""


class Refused(Exception):
    """The server will never accept this, so retrying cannot help."""


def send(url: str, key: str, kind: str, records: list) -> None:
    request = urllib.request.Request(  # noqa: S310  scheme is checked in main()
        f"{url}/api/v1/ingest/{kind}", data=json.dumps({"records": records}).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": key, "User-Agent": "aegis-agent/1.0"})
    delay = 2  # main() has already limited the address to http(s)
    while True:
        try:
            with urllib.request.urlopen(request, timeout=30):  # noqa: S310  # nosec B310
                return
        except urllib.error.HTTPError as exc:
            if exc.code not in (408, 429) and exc.code < 500:
                raise Refused(f"server answered {exc.code}: {exc.read(300).decode(errors='replace')}") from exc
            reason = f"status {exc.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            reason = str(getattr(exc, "reason", exc))
        print(f"cannot send ({reason}); retrying in {delay} s", file=sys.stderr)
        time.sleep(delay)
        delay = min(delay * 2, 60)


class State:
    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            self.data = json.loads(path.read_text())
        except (OSError, ValueError):
            self.data = {}

    def save(self, **values: int) -> None:
        self.data.update(values)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data))
        temporary.replace(self.path)  # atomic, so a crash cannot leave half a file


def read_lines(path: Path, state: State, from_start: bool) -> tuple[list[str], dict[str, int]]:
    """New complete lines since the last call. Notices rotation and truncation."""
    info = path.stat()
    offset = state.data.get("offset")
    if offset is None:
        offset = 0 if from_start else info.st_size
    elif state.data.get("inode") != info.st_ino or info.st_size < offset:
        offset = 0
    lines = []
    with path.open("rb") as handle:
        handle.seek(offset)
        while len(lines) < BATCH:
            line = handle.readline()
            if not line.endswith(b"\n"):
                break  # still being written
            offset += len(line)
            if text := line.decode("utf-8", "replace").strip():
                lines.append(text[:16000])
    return lines, {"offset": offset, "inode": info.st_ino}


def read_windows(state: State, from_start: bool) -> tuple[list[dict], dict[str, int]]:
    after = state.data.get("record", 0)
    script = POWERSHELL % {"ids": WINDOWS_EVENTS, "after": after, "batch": BATCH,
                           "hours": 24 if from_start or after else 1}
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "-"], input=script,  # noqa: S607
                            capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    if result.returncode:
        raise SystemExit("Could not read the Security log. Run this from an Administrator prompt.\n" + result.stderr[:500])
    records = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
    return records, {"record": max([after, *(r["RecordId"] for r in records)])}


def main() -> None:
    parser = argparse.ArgumentParser(description="Send logs to AEGIS ONE. Put the source key in AEGIS_KEY.")
    parser.add_argument("--url", required=True)
    parser.add_argument("--kind", required=True, choices=["linux", "windows", "json", "app"])
    parser.add_argument("--file", type=Path, help="log file to follow (not used for windows)")
    parser.add_argument("--state", type=Path, default=Path("aegis_agent.state"))
    parser.add_argument("--from-start", action="store_true", help="also send what is already in the log")
    parser.add_argument("--once", action="store_true", help="send what is new, then stop")
    parser.add_argument("--interval", type=float, default=5)
    args = parser.parse_args()
    key = os.environ.get("AEGIS_KEY") or sys.exit("Set AEGIS_KEY to the key shown when you created the source.")
    url = urlsplit(args.url)
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")):
        sys.exit("Use an https:// address. Plain http is only allowed for localhost.")
    if (args.kind == "windows") == bool(args.file):
        sys.exit("Give --file for text logs, and leave it out for windows.")
    state = State(args.state)
    try:
        while True:
            records, position = (read_windows(state, args.from_start) if args.kind == "windows"
                                 else read_lines(args.file, state, args.from_start))
            if records:
                send(args.url.rstrip("/"), key, args.kind, records)
                print(f"sent {len(records)} records")
            state.save(**position)
            if len(records) < BATCH:
                if args.once:
                    return
                time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    except Refused as exc:
        sys.exit(str(exc))
    except OSError as exc:
        sys.exit(f"Cannot read the log: {exc}")


if __name__ == "__main__":
    main()
