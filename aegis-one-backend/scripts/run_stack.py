"""Starts the whole platform on this machine for a test, without Docker: python scripts/run_stack.py

PostgreSQL (throwaway, from database/tests/run.sh), Redis, Core, detection worker, analyst, scanner and a mail
server that writes every mail to a file. Needs: mvn package in backend, and the Python packages installed.
Everything stops and is forgotten with Ctrl+C. Never use this for real data: the passwords and keys are public.
"""
import os
import pathlib
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PORT, CONSOLE = os.environ.get("PORT", "8080"), os.environ.get("CONSOLE_URL", "http://127.0.0.1:4175")
PG, REDIS, SMTP, ANALYST = "55440", "56390", 52525, "58000"
work = pathlib.Path(os.environ.get("STACK_DIR") or tempfile.mkdtemp(prefix="aegis-stack-"))
(work / "mail").mkdir(parents=True, exist_ok=True)
children: list[subprocess.Popen] = []


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda t: self.wfile.write(t.encode() + b"\r\n")  # noqa: E731
        say("220 test")
        to = "unknown"
        while line := self.rfile.readline().decode().rstrip():
            if line.startswith("RCPT TO:"):
                to = re.sub(r".*<(.*)>.*", r"\1", line)
            if line == "DATA":
                say("354 go")
                body = b""
                while (part := self.rfile.readline()) != b".\r\n":
                    body += part
                (work / "mail" / f"{time.time_ns()}-{to}.txt").write_bytes(body)
            say("221 bye" if line == "QUIT" else "250 ok")


def start(name, command, cwd=ROOT, **env):
    children.append(subprocess.Popen(command, cwd=cwd, env={**os.environ, **env}, stdout=open(work / f"{name}.log", "w"), stderr=subprocess.STDOUT))


def stop(*_):
    for p in children:
        p.terminate()
    if data:
        end = [shutil.which("pg_ctl") or "/usr/lib/postgresql/16/bin/pg_ctl", "-D", f"{data}/data", "-m", "immediate", "stop"]
        subprocess.run(["runuser", "-u", "postgres", "--", *end] if os.getuid() == 0 else end, stdout=subprocess.DEVNULL)
    sys.exit(0)


data = ""
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
out = subprocess.run([ROOT / "database/tests/run.sh"], env={**os.environ, "KEEP": "1", "TEST_LISTEN": "localhost", "TEST_PGPORT": PG}, capture_output=True, text=True)
if out.returncode:
    sys.exit(out.stdout + out.stderr)
data = re.search(r"PGHOST=(\S+)", out.stdout)[1]
threading.Thread(target=socketserver.ThreadingTCPServer(("127.0.0.1", SMTP), Mail).serve_forever, daemon=True).start()
start("redis", ["redis-server", "--port", REDIS, "--save", "", "--bind", "127.0.0.1"])
time.sleep(0.5)
redis = f"redis://127.0.0.1:{REDIS}"
keys = {k: f"test-only-{k.lower()}-0123456789012345678901" for k in ("JWT_SECRET", "ENCRYPTION_KEY", "SCAN_SIGNING_KEY", "CLOUD_SIGNING_KEY", "INTERNAL_TOKEN")}
start("core", ["java", "-jar", str(ROOT / "backend/target/aegis-core.jar")], **keys, PORT=PORT, DATABASE_URL=f"jdbc:postgresql://localhost:{PG}/aegis_test?stringtype=unspecified", REDIS_URL=redis, ANALYST_URL=f"http://127.0.0.1:{ANALYST}",
      MAIL_HOST="127.0.0.1", MAIL_PORT=str(SMTP), MAIL_TLS="false", COOKIE_SECURE="false", PUBLIC_URL=CONSOLE, STORAGE_DIR=str(work / "files"), LOGIN_LIMIT="1000", API_LIMIT="100000")
start("worker", [sys.executable, "-m", "aegis.worker"], ROOT / "intelligence", DATABASE_URL=f"postgresql://aegis_detect@localhost:{PG}/aegis_test", REDIS_URL=redis)
start("analyst", [sys.executable, "-m", "uvicorn", "aegis.analyst:app", "--port", ANALYST], ROOT / "intelligence", INTERNAL_TOKEN=keys["INTERNAL_TOKEN"])
start("scanner", [sys.executable, "-m", "aegis_scanner.worker"], ROOT / "scanner", REDIS_URL=redis, SCAN_SIGNING_KEY=keys["SCAN_SIGNING_KEY"])
for _ in range(120):
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/v1/health/ready", timeout=2)
        break
    except OSError:
        time.sleep(0.5)
else:
    print((work / "core.log").read_text()[-3000:])
    stop()
print(f"ready: http://127.0.0.1:{PORT}, logs and mails in {work}", flush=True)
while True:
    time.sleep(1)
    for p in children:
        if p.poll() is not None:
            print(f"stopped: {p.args}", flush=True)
            stop()
