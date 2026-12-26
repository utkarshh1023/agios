# API contracts

Base path `/api/v1`. Every endpoint is described in [`contracts/openapi.yaml`](../contracts/openapi.yaml), with its permission. Most of it is generated from the code, and a test fails when the file and the running service differ. The table below is the overview.

## Rules for every endpoint

- **Organization** comes from the token. Another organization's record answers `404`, the same as a missing one.
- **Errors** use one shape (RFC 9457) with a stable `code` and a `request_id`.
- **Lists** use `limit` and `cursor`, and named filters. Unknown fields in a body are an error; unknown parameters in the address are ignored.
- **Slow work** (scans, cloud assessments) answers `202`. The result shows up on the record, and open consoles are told.
- **Limits** per person, per log source and, for sign-in, per address: `429`. The analyst also has a daily limit per organization.

## Endpoints

| Method and path | Permission |
| --- | --- |
| Authentication, account, organization, members, audit | see `openapi.yaml` |
| `GET /dashboard/overview` | `dashboard:read` |
| `GET /dashboard/security-score` | `dashboard:read` |
| `PUT /dashboard/security-score/weights` | `score:configure` |
| `GET /dashboard/threat-trends` | `dashboard:read` |
| `GET /assets` · `GET /assets/{id}` (with history, scans and connections) | `assets:read` |
| `POST /assets` · `PATCH /assets/{id}` · `DELETE /assets/{id}` | `assets:write` |
| `PUT /assets/{id}/software` (list, lockfile or SBOM) · `POST /assets/{id}/links` · `DELETE /asset-links/{id}` | `assets:write` |
| `GET /scan-authorizations` · `GET /scan-quiet-hours` | `assets:read` |
| `POST /scan-authorizations` · `POST /scan-authorizations/{id}/verify` · `DELETE /scan-authorizations/{id}` · `PUT /scan-quiet-hours` | `domains:manage` |
| `POST /assets/{id}/scan` | `scans:run` |
| `GET /vulnerabilities` · `GET /vulnerabilities/{id}` · `GET /vulnerabilities/summary` | `vulns:read` |
| `PATCH /vulnerabilities/{id}` | `vulns:write` |
| `POST /ingest/{kind}` | source key |
| `GET /events` | `events:read` |
| `GET /log-sources` · `POST /log-sources` · `POST /log-sources/{id}/rotate-key` · `PATCH /log-sources/{id}` | `sources:manage` |
| `GET /alerts` · `GET /alerts/{id}` | `alerts:read` |
| `PATCH /alerts/{id}` | `alerts:write` |
| `GET /detection-rules` · `GET /detection-suppressions` · `GET /models` | `rules:read` |
| `PATCH /detection-rules/{code}` · `POST /detection-rules/{code}/suppressions` · `DELETE /detection-suppressions/{id}` | `rules:write` |
| `GET /attack-graph` · `GET /attack-paths` | `graph:read` |
| `POST /ai/chat` · `GET /ai/conversations` · `DELETE /ai/conversations/{id}` · `GET /ai/usage` | `ai:use` |
| `GET /cloud/accounts` · `GET /cloud/findings` · `GET /cloud/resources` | `cloud:read` |
| `POST /cloud/accounts` · `POST /cloud/accounts/{id}/assess` · `DELETE /cloud/accounts/{id}` | `cloud:manage` |
| `GET /incidents` · `GET /incidents/{id}` · `GET /evidence/{id}/download` · `GET /playbooks` | `incidents:read` |
| `POST /incidents` · `PATCH /incidents/{id}` · `PATCH /incidents/{id}/status` · `POST /incidents/{id}/notes` · `POST /incidents/{id}/evidence` · `POST /incidents/{id}/actions` · `POST /response-actions/{id}/complete` | `incidents:write` |
| `POST /response-actions/{id}/approve` · `POST /response-actions/{id}/reject` | `actions:approve` |
| `GET /compliance/frameworks` · `GET /compliance/controls` · `GET /compliance/evidence/{id}/download` | `compliance:read` |
| `PUT /compliance/controls/{id}/review` · `POST /compliance/controls/{id}/evidence` | `compliance:write` |
| `GET /reports` · `GET /reports/{id}/content` (the browser makes the PDF) | `reports:read` |
| `POST /reports` | `reports:create` |
| `GET /notifications` · `POST /notifications/read` · `POST /live/ticket` · WebSocket `/live` | signed in |
| `GET /search` | results filtered by permission |
| `GET /health/live` · `GET /health/ready` | none, no detail shown |

## How the AI answers

`POST /ai/chat` returns statements, not one block of text:

```json
{
  "statements": [
    { "kind": "confirmed_finding", "text": "Log4Shell is open on web-01.", "sources": ["finding:7f3a..."] },
    { "kind": "inference", "text": "It may explain the outbound traffic at 14:02.", "sources": ["finding:7f3a...", "alert:91bc..."] },
    { "kind": "recommendation", "text": "Upgrade log4j-core to 2.17.1 or later.", "sources": ["finding:7f3a..."] },
    { "kind": "not_available", "text": "There are no process logs for web-01 in this period.", "sources": [] }
  ]
}
```

Core checks each answer before showing it. A confirmed finding must cite a record that was in the retrieved set and is itself confirmed; otherwise it is downgraded or dropped. This stops invented records. It cannot prove that a sentence describes its source correctly, so the console always shows the sources beside it.
