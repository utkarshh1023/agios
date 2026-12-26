# AEGIS ONE

**Intelligent Security. Complete Visibility.**

A security platform for organizations without a large security team. It shows what they have, what is weak, what is happening, and what to fix first.

> **Status: complete in code, not in use yet.** All ten modules work together and are tested on one machine. It runs in Docker on Windows. It has not run on a real AWS account, against a real website, or in front of outside testers. Read [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) before you rely on it.

![Overview, sample data](docs/screenshots/overview.png)

## Two folders

`aegis-one-backend` (this one, for IntelliJ IDEA) and `aegis-one-frontend` (for VS Code). Keep them next to each other: `start.cmd` here builds and starts both.

## Start

| | Windows | Linux, macOS |
| --- | --- | --- |
| **The real thing.** Needs Docker | `start.cmd` | `./start.sh` |
| **A look at sample data.** Needs Node.js 22 | `start-demo.cmd` in `aegis-one-frontend` | `npm ci && npm run demo` in `aegis-one-frontend` |

The first real start takes several minutes. Then open <http://localhost:8088>, create an account, and find the confirmation mail at <http://localhost:8026>. More in [Operations](docs/09-operations.md).

## What it does

| Module | In short |
| --- | --- |
| Accounts and organizations | Four roles, two-step sign-in, invitations, a tamper-evident audit trail |
| Overview | An explainable score, trends, and the next three things to do |
| Attack surface | Systems, proof of ownership, outside checks of TLS, headers and open ports |
| Vulnerabilities | Compares installed software with OSV, NVD, CISA KEV and EPSS, and sorts by real priority |
| Threat monitoring | Twelve detection rules, two of them statistical, with MITRE ATT&CK, on Linux, Windows, web server, JSON and Wazuh logs |
| Attack paths | A digital twin that shows how someone could reach important data, and the best single fix |
| AI analyst | Answers from your records only, with sources. Works offline; an outside model is optional |
| Cloud | 13 read-only AWS checks through a role, never a stored key |
| Incidents | Automatic correlation, plans, evidence, responses that a person approves with a fresh code |
| Compliance and reports | SOC 2 and ISO 27001 preparation, five reports as PDF |

## The parts

Console (React, in the folder `aegis-one-frontend` next to this one) · [Core](backend/README.md) (Java, Spring Boot) · [Detection and analyst](intelligence/README.md) (Python) · [Scanner](scanner/README.md) · [Cloud worker](cloud/README.md) · [Log agent](agent/aegis_agent.py)

## Documents

1. [Architecture](docs/01-architecture.md)
2. [Database](docs/02-database.md)
3. [API](docs/03-api.md)
4. [Threat model](docs/04-threat-model.md)
5. [Scoring and detection](docs/05-scoring-and-detection.md)
6. [Design system](docs/06-design-system.md)
7. [Roadmap](docs/07-roadmap.md)
8. [Risks](docs/08-risks.md)
9. [Operations](docs/09-operations.md)

## Check it yourself

On Linux or WSL:

```bash
./database/tests/run.sh                                   # rules the database enforces
cd backend && mvn verify                                  # Core with everything around it
cd intelligence && pytest                                 # also in scanner and cloud
cd ../aegis-one-frontend && npm test && npm run e2e       # console on sample data
cd ../aegis-one-frontend && npm run build && npm run e2e:stack   # a real browser against the whole platform
```

## Responsible use

AEGIS ONE scans only assets whose ownership has been proven. It assesses and explains; it never exploits anything, and changes nothing in your systems.
