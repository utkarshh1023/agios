# Roadmap

**Where we are:** the code of all six phases is written and tested on one machine. Not passed yet: the gates that need the outside world (a real AWS account, a real domain to scan, real mail, a live demo, a penetration test). See [the status](../DEVELOPMENT_STATUS.md).

Each phase ends with working, tested software. A phase is finished when its gate passes, not when its code is written.

| Phase | Builds | Gate |
| --- | --- | --- |
| **1 Planning** | Architecture, database, contracts, threat model, design system | Schema runs on real PostgreSQL. Isolation tests pass. Contracts validate |
| **2 Interface** | Design system in code, sidebar, top bar, overview, both themes, all states, CI | Works at phone and desktop width. Accessibility checks pass. No dead buttons: sections not built yet say so. Sample data is labelled |
| **3 Foundation** | Spring Boot, accounts, MFA, roles, organizations, invitations, audit, Compose | Service matches `openapi.yaml`. Each endpoint is tested with every role and from a second organization |
| **4 Core engines** | Assets, ownership proof, scanner, vulnerability feeds, log ingestion, rules, anomaly detection, score | An attack replayed from logs becomes an alert. An unproven domain cannot be scanned. Model metrics are published, good or bad |
| **5 Intelligence** | Attack graph, AI analyst, AWS, incidents, approved actions | A planted path is found and explained. The analyst passes an invention and prompt-injection test set. AWS checks run on a real test account |
| **6 Completion** | Compliance, reports, notifications, search, monitoring, AWS deployment, security testing | Full end-to-end run. ZAP and image scans clean. A backup is actually restored. Live demo is up |

## First sellable version

All ten modules is a large product. If the goal is a first customer, the shortest useful path is Phases 2 and 3, then **attack surface, vulnerabilities and the posture score** from Phase 4, with one PDF report. It is valuable within minutes of adding a domain, needs no agent, and needs no training data. The rest then follows with real feedback.

## What only you can give

| Needed | For |
| --- | --- |
| Docker Desktop on your computer | The first start with containers |
| A domain you own | The first real scan |
| A separate, empty AWS account | The first real cloud check, with no risk to anything |
| A mail service | Sign-up links that really arrive |
| An AWS budget | A live demo |
| An LLM API key, optional | More than the offline analyst |
| A lawyer and an outside security test | Before the first customer |
