# Development status

Updated 27 December 2026. "Tested" means that a program checked it, not that it was read through.

| Part | Status | Tests |
| --- | --- | --- |
| Database, 9 migrations | Built | 61 |
| Core, all modules | Built | 71, over HTTP with real PostgreSQL, Redis, detection worker and analyst |
| Console, dark and light | Built, on real data and on sample data | 59 unit and component, 8 in a browser on sample data, 1 long one in a browser against the whole platform |
| Detection worker and analyst | Built, 12 rules | 133 |
| Scanner | Built | 37, against servers on the same machine |
| Cloud worker, 13 AWS checks | Built | 15, against a stand-in for AWS (moto) |
| Compose, monitoring, backup | Written | See "Not verified" |
| API contract, 93 paths | Built | Validated, and compared with the running service |

The long browser test signs up, follows the mail link, turns on two-step sign-in, adds a system and a log source, sends the logs of a break-in, sees the alert appear by itself, opens the incident, approves a response with a fresh code, downloads the evidence and a PDF, and invites a colleague who can only read.

It also passed with the passwords, Redis permissions and nginx settings taken from `compose.yaml`, with the parts running as ordinary programs.

The GitHub workflow runs all of these on every push, starts the whole platform in containers, and looks for known weaknesses in the Core image and for secrets. It passed on 27 December 2026.

## Not verified

- **Containers ran for the first time on 26 December 2026**, on Windows 11 with Docker Desktop. All services started, Flyway applied the migrations, and an account was made, confirmed by mail, signed in with two steps and reached the overview. Not yet tried in containers: sending logs until an alert appears, scans, AWS, the analyst, and what the monitoring profile shows (it starts).
- **OSV, NVD, KEV and EPSS** were tested against stand-ins with the format of their documentation. Not the real services.
- **AWS** was tested against moto only. No real account.
- **The scanner** has not looked at a real website.
- **Anthropic, OpenAI, Ollama** were tested against stand-ins only.
- **A real mail server** was not used, only a test one without TLS.
- The backup and restore **scripts** were not run. The commands inside for the database were: the restored copy was identical, permissions included.
- The Prometheus rules and the Grafana dashboard were not loaded. The metrics page itself is tested.
- `start.cmd` and `start-demo.cmd` both ran on Windows. The log agent was not tested again.
- **No outside security test.** Needed before the first customer.

## Not built

- Elasticsearch and Kafka: nothing measured asks for them yet ([decisions](docs/01-architecture.md)).
- Connectors that carry out responses. A person does it and records it.
- Embeddings for the analyst, malware scan of uploads, a daily outside copy of the audit chain, access for our own support staff, single sign-on, billing.
- CIS Controls: needs a paid licence.
- Other clouds than AWS, and Terraform.

## Measured

On two cores, everything on one machine, one organization with 5,000 systems, 25,000 vulnerabilities, 20,000 alerts and 500,000 events:

| Page | Middle of 15 calls |
| --- | --- |
| Overview | 0.63 s |
| Lists of systems, vulnerabilities, alerts, events | 0.02 to 0.10 s |
| Text search in events | 0.28 s |
| Attack graph | 0.15 s |

One detection worker handles about 310 events a second (380 before the two statistical rules). The sign-in model lost to a plain rule (F1 0.40 against 0.51) and is not in use.

## Next

1. The log-to-alert path in containers.
3. One real domain, one empty AWS account, one mail service.
4. An outside security test.
