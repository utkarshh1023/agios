# Architecture

## In one paragraph

AEGIS ONE is one Java application that owns every business rule and every customer record, one Python package that does detection and AI, two isolated workers that look at customers' systems and AWS accounts, and one PostgreSQL database that itself refuses to mix customers. Everything else (Elasticsearch, Kafka, Neo4j, more services) waits until a measured limit calls for it.

## The system

```mermaid
flowchart TB
  B[Browser console<br/>React] -->|HTTPS, WebSocket| N[Reverse proxy]
  G[Log agents] -->|source key| N
  N --> J[Core<br/>Java, Spring Boot]
  J -->|raw logs, signed orders| R[(Redis Streams)]
  R --> D[Detection worker<br/>Python]
  D -->|events, detections, anomalies| P[(PostgreSQL)]
  J --> P
  J -->|question and permitted records| A[AI analyst<br/>Python, FastAPI]
  A -.->|optional| L[LLM provider]
  R --> S[Scanner<br/>isolated network]
  S -->|verified assets only| T[Customer's public assets]
  R --> C[Cloud worker]
  C -->|read-only role| W[AWS]
  J --> F[(File storage<br/>evidence, reports)]
  J --> V[Vulnerability feeds]
```

## Who owns what

| Part | Owns | Must never |
| --- | --- | --- |
| **Core** (Java) | Accounts, tenants, permissions, all APIs, alerts, incidents, scores, graph, compliance, reports, audit | Run model code, or send scan traffic |
| **Detection worker** (Python) | Parsing logs, rules, anomaly models. Reads settings, adds events, detections and anomalies | See users or incidents, or change anything already written. Its database role cannot |
| **AI analyst** (Python) | Prompting, retrieval ranking, checking that answers cite real records | Hold database credentials, or decide what a person may see. Core sends only permitted records |
| **Scanner** | DNS, TLS, header and service checks against one approved target per job | Reach the database or internal network, or choose its own targets |
| **Cloud worker** (Python) | Reading AWS settings with a role that the customer made, and comparing them with 13 checks | Reach the database, or call anything in AWS that changes something |
| **PostgreSQL** | The truth, and the last line of defence between tenants | |

## What we keep from Sentinel X

Sentinel X stays as it is and keeps working. These parts are copied and adapted, because they are already built and tested:

| From Sentinel X | In AEGIS ONE |
| --- | --- |
| Log parsers, 10 detection rules, ATT&CK catalogue, crash-safe queue handling | `intelligence/`, almost unchanged. Every query gains an organization |
| Redaction, consent and offline mode of the analyst | `intelligence/`, extended from one incident to questions about everything |
| Session, MFA, lockout and audit-chain design | Same design, rewritten in Java |
| Version-range matching for CVEs | Same logic, rewritten in Java and checked with the existing test cases |
| Components, charts, live updates and API client of the console | `aegis-one-frontend`, given the new design and a light theme |
| Log agent, test scenarios, CI and container hardening | Reused |

What it lacks, and why this is a new product and not an upgrade: organizations (it serves exactly one), scanning, cloud, attack graph, compliance, real machine learning, approved response actions.

## How a tenant stays separate

Four independent layers. All must fail before one customer sees another's data.

1. **Token.** The organization comes from the signed access token, never from the URL or body.
2. **Service.** Each method declares a permission. Membership is checked against the database on every request, so removing someone works at once.
3. **Row-level security.** Each transaction starts with `SET LOCAL app.organization_id`. PostgreSQL then hides every other row. If the code forgets, the result is nothing, not everything.
4. **Foreign keys.** Tenant tables reference each other by `(organization_id, id)`, so a link across tenants cannot be stored.

Layers 3 and 4 exist and are tested today: see [the database](02-database.md).

**What this does not stop:** code that sets the *wrong* organization on purpose. Only one class may set it, and a build test enforces that.

## From log line to approved response

```mermaid
sequenceDiagram
  participant Agent
  participant Core
  participant Redis
  participant Worker as Detection worker
  participant DB as PostgreSQL
  participant Person
  Agent->>Core: logs, with source key
  Core->>Redis: queue
  Core-->>Agent: 202 accepted
  Worker->>Redis: read batch
  Worker->>DB: events and detections, one transaction
  Worker->>Redis: acknowledge, then nudge Core
  Core->>DB: detections without an alert
  Core->>DB: alert, incident, timeline
  Core-->>Person: live notification
  Core->>DB: proposed action
  Person->>Core: approve, with fresh MFA code
  Core->>DB: action result and audit entry
```

The nudge is only a hint. Core also looks for unprocessed detections every few seconds, so a lost message delays an alert but cannot lose it.

## Decisions

Each one says what would change our mind.

**1. Java core, Python detection.** Java fits tenancy, permissions and transactions. The detection code already works in Python and machine learning belongs there. *Rejected:* rewriting the detection engine in Java, which costs weeks and adds nothing for a customer.

**2. One Java application, one package for each module.** Repositories and controllers are package-private, so another module can only use a service. Spring Modulith was planned to enforce more, but is not used. *Change when* a module needs to scale or deploy on its own.

**3. The attack graph lives in PostgreSQL, not Neo4j.** The brief allows an equivalent. A customer's graph is thousands of nodes, which fits in memory for path search. Keeping it here means the same tenant isolation, backup and transactions as everything else. *Change when* one graph passes about 100,000 edges, or path search takes over 2 seconds.

**4. Redis Streams first, Kafka later.** Sentinel X measured about 550 events a second for one worker. Splitting the stream by organization scales that by adding workers. *Change when* sustained load passes 5,000 events a second, or several consumers need to replay history.

**5. PostgreSQL search first, Elasticsearch not yet.** Measured: a text search in 500,000 events takes about 0.3 seconds. Elasticsearch would hold a copy, never the source of truth. *Change when* event search over 30 days takes over 2 seconds.

**6. Retrieval by words now, embeddings in PostgreSQL later.** Core sends at most 480 permitted records and the analyst ranks them by words, which needs no model. The table for embeddings (pgvector) exists and is not used yet. In PostgreSQL, retrieval passes through the same tenant isolation. A separate vector database would need its own, and a mistake there leaks one customer's incidents into another's answers.

**7. Several vulnerability sources, not only NVD.** Since April 2026 NVD fully describes only the CVEs it ranks highest, so matching on NVD alone would silently miss most. We combine CVE records, OSV and GitHub advisories (packages), NVD, CISA's exploited list and EPSS, and record who scored what. An unscored CVE is shown as unscored.

**8. Sample data lives in separate demo organizations.** An organization is demo or real for ever; the database refuses to change it. A demo organization cannot scan, connect to AWS or send notifications. Sample and real data can therefore never share a screen.

**9. Super Admin does not mean "sees everything".** Platform staff manage accounts, not customer data. Looking inside an organization needs a time-limited grant from its owner, and both sides see it in the audit trail.

**10. JPA for accounts, SQL for the rest.** Accounts are a few objects that change, which suits JPA. Lists, scores and graphs are questions to the database, and are written as SQL with bound parameters through one small class, `platform/Db`. Its column names are the names in the API.

**11. A small Redis client of our own.** About 160 lines for the ten commands we use. It exists because the workspace could not download a library. *Change to* Lettuce when Redis needs a cluster or failover.

**12. Migrations run in their own container.** Flyway runs as the owner of the tables and then exits. The service itself has a role that cannot change the schema.

**13. A person carries out responses.** After approval, AEGIS ONE says what to do and records who did it. It has no write access to any customer system. *Change when* connectors for specific products are built and reviewed.

## Versions

Java 21, Spring Boot 4.1.0, PostgreSQL 16, Redis 8 in Compose (tested with 7.0.15), Python 3.13, Node 22, React 19. Exact versions are pinned when each part is first built.

## Folder structure

Two folders next to each other, so each opens in its own editor: `aegis-one-backend` (IntelliJ IDEA) and `aegis-one-frontend` (VS Code).

```text
aegis-one-backend/
  backend/                       Java core
    src/main/java/com/aegisone/
      authentication/ organizations/ assets/ vulnerabilities/ threatmonitoring/
      incidents/ attackgraph/ cloudsecurity/ aianalyst/ compliance/ reports/
      dashboard/ notifications/ search/ audit/
      platform/                  tenant context, errors, security config
    src/main/resources/db/migration/   V1 to V9
  intelligence/                  detection worker and AI analyst
    aegis/                       parsing, rules, worker, sign-in model, analyst
    evaluation/                  training, results
  scanner/                       isolated scan worker
  cloud/                         reads AWS settings
  agent/                         log collector for customer machines
  contracts/                     API and scoring contracts
  database/tests/                isolation tests
  compose.yaml, start.cmd, start.sh   the whole platform on one machine
  infrastructure/                database roles, monitoring, backup
  docs/

aegis-one-frontend/              React console
  src/components/ features/ lib/ styles/
  src/demo/                    stands in for Core in demo builds
```

Inside each Java module: a controller (checks input and permission), a service (rules, one transaction for each request) and its queries. Tests fail when a controller contains SQL, or when a second class sets the organization.
