# Core

The Java service. It owns accounts, organizations, permissions, every API and every business rule.

```bash
mvn verify          # 70 tests, over HTTP, with real PostgreSQL, Redis, detection worker and analyst
```

The tests start what they need. That takes Linux or WSL with Java 21, PostgreSQL 16 with pgvector, `redis-server`, and Python with the `intelligence` package installed. To run it, use `start.cmd` or `start.sh` in the main folder.

How it is built: a controller checks input and permission, a service holds the rules, and SQL goes through `platform/Db`. Each request is one transaction that names its organization, and PostgreSQL hides everything else.

| Package | Does |
| --- | --- |
| `platform` | Organization of each request, errors, sign-in tokens, Redis, mail, files, metrics |
| `authentication`, `organizations`, `audit` | Accounts, two-step sign-in, members, roles, the audit chain |
| `assets`, `vulnerabilities` | Systems, proof of ownership, orders to the scanner, matching software with OSV, NVD, KEV and EPSS |
| `threatmonitoring`, `incidents`, `notifications` | Log intake, alerts, correlation, incidents, approved responses, live updates |
| `cloudsecurity`, `attackgraph` | AWS accounts and findings, the digital twin and attack paths |
| `aianalyst`, `compliance`, `reports`, `dashboard`, `search` | Questions, controls, reports, the score |
