# Scanner

Looks at a customer's own systems from the outside: certificates, TLS versions, security headers and common open ports. It never signs in and never tries a weakness.

It has no database access. Core signs each job; this worker checks the signature, age, proof of ownership and scope again, looks the name up once, refuses every address that is not public, and connects only to that address.

```bash
pip install -e ".[dev]" && pytest    # needs redis-server; talks only to this machine
```

Settings: `REDIS_URL`, `SCAN_SIGNING_KEY` (at least 32 bytes, shared with Core).
