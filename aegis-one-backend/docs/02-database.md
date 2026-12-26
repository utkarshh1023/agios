# Database

PostgreSQL 16. The schema is in nine Flyway migrations and has been run, not only drawn. These tables exist and are not used yet: `ai_chunks`, `attack_graph_nodes`, `attack_graph_edges`, `attack_paths` (the graph is built from the other tables when it is read), `response_playbooks`, `threat_indicators` and `vulnerability_affected`.

| Migration | Adds |
| --- | --- |
| V1 | Accounts, organizations, roles and permissions, audit trail |
| V2 | Scan authorizations, assets, scans, vulnerabilities |
| V3 | Log sources, events, rules, models, detections, alerts, incidents |
| V4 | Timeline, evidence, playbooks, response actions |
| V5 | AWS accounts, resources and findings, attack graph |
| V6 | AI analyst, compliance, reports, notifications, score |

Until the first real deployment a migration may still be edited. After that, changes are new files only.

## Rules the database enforces itself

The Java service checks all of these too. The database is there for the day the service has a bug. `database/tests/run.sh` proves each one.

- A session sees one organization's rows, and none if no organization is set.
- A row cannot link to another organization's row.
- The service cannot edit or delete audit entries, or switch off protection.
- The Python worker can add detections. It cannot read users or incidents, or rewrite events.
- Nothing is scanned without a current proof of ownership that covers that exact asset. A demo organization cannot scan at all.
- A response action starts as a proposal, runs only after a named person approves it, and cannot be altered afterwards.
- An anomaly is always "potential", never "confirmed".
- A model cannot be activated without published metrics.

## Choices worth knowing

- **Events are split by month.** Old ones are removed by dropping a partition. An alert keeps a copy of its events, so evidence outlives them.
- **CVEs are shared, findings are not.** `vulnerabilities` is public knowledge; `asset_vulnerabilities` says which customer has which.
- **One known exception.** `refresh_tokens` has no row-level security, because it is read before the organization is known. It is found only by a secret's hash.
- **Large customers and AI search.** The vector index is filtered by organization after searching, which can return too few results for a small customer among large ones. Phase 5 turns on pgvector's iterative scan and measures it.

## Diagrams

Generated from the running database by `scripts/build_erd.py`. Outside the first diagram, `organization_id` is left out: every table has it except the shared ones (`vulnerabilities`, `vulnerability_affected`, `ml_models`, `compliance_frameworks`, `compliance_controls`).

<!-- diagrams -->
### Accounts and organizations

```mermaid
erDiagram
  roles ||--o{ role_permissions : "role_code"
  permissions ||--o{ role_permissions : "permission_code"
  users ||--o{ organization_members : "user_id"
  organizations ||--o{ organization_members : "organization_id"
  roles ||--o{ organization_members : "role_code"
  users ||--o{ organization_invitations : "invited_by"
  organizations ||--o{ organization_invitations : "organization_id"
  roles ||--o{ organization_invitations : "role_code"
  users ||--o{ refresh_tokens : "user_id"
  organizations ||--o{ refresh_tokens : "organization_id"
  users ||--o{ user_tokens : "user_id"
  users ||--o{ mfa_recovery_codes : "user_id"
  organizations ||--o{ audit_logs : "organization_id"
  users {
    uuid id PK
    citext email
    varchar full_name
    varchar password_hash
    timestamptz email_verified_at
    boolean is_platform_admin
    varchar status
    integer failed_logins
    timestamptz locked_until
    boolean mfa_enabled
    text mfa_secret
    bigint mfa_last_step
    timestamptz last_login_at
  }
  organizations {
    uuid id PK
    varchar name
    varchar slug
    boolean is_demo
    varchar status
    jsonb settings
  }
  roles {
    varchar code PK
    varchar name
    text description
  }
  permissions {
    varchar code PK
    text description
  }
  role_permissions {
    varchar role_code PK
    varchar permission_code PK
  }
  organization_members {
    uuid organization_id PK
    uuid user_id PK
    varchar role_code FK
    varchar status
    timestamptz joined_at
  }
  organization_invitations {
    uuid id PK
    uuid organization_id FK
    citext email
    varchar role_code FK
    char token_hash
    uuid invited_by FK
    timestamptz expires_at
    timestamptz accepted_at
  }
  refresh_tokens {
    uuid id PK
    uuid family_id
    uuid user_id FK
    uuid organization_id FK
    char token_hash
    timestamptz issued_at
    timestamptz expires_at
    timestamptz used_at
    timestamptz revoked_at
    inet ip
    varchar user_agent
  }
  user_tokens {
    char token_hash PK
    uuid user_id FK
    varchar purpose
    timestamptz expires_at
    timestamptz used_at
  }
  mfa_recovery_codes {
    uuid user_id PK
    char code_hash PK
    timestamptz used_at
  }
  audit_logs {
    bigint id PK
    uuid organization_id FK
    timestamptz occurred_at
    uuid actor_id
    varchar actor_label
    varchar action
    varchar target_type
    varchar target_id
    varchar outcome
    inet ip
    jsonb detail
    char previous_hash
    char hash
  }
```

### Assets and vulnerabilities

```mermaid
erDiagram
  scan_authorizations ||--o{ assets : "authorization_id"
  assets ||--o{ asset_scans : "asset_id"
  assets ||--o{ asset_changes : "asset_id"
  asset_scans ||--o{ asset_changes : "scan_id"
  assets ||--o{ asset_software : "asset_id"
  vulnerabilities ||--o{ vulnerability_affected : "cve_id"
  assets ||--o{ asset_vulnerabilities : "asset_id"
  vulnerabilities ||--o{ asset_vulnerabilities : "cve_id"
  asset_vulnerabilities ||--o{ asset_vulnerability_history : "asset_vulnerability_id"
  assets ||--o{ asset_links : "from_asset_id"
  assets ||--o{ asset_links : "to_asset_id"
  scan_authorizations {
    uuid id PK
    varchar scope_kind
    varchar scope_value
    varchar method
    varchar challenge
    varchar status
    uuid requested_by FK
    timestamptz verified_at
    timestamptz expires_at
  }
  assets {
    uuid id PK
    varchar kind
    varchar name
    varchar address
    varchar environment
    smallint criticality
    smallint business_impact
    boolean internet_exposed
    uuid owner_id FK
    uuid authorization_id FK
    varchar source
    text tags
    smallint risk_score
    timestamptz last_scanned_at
    timestamptz archived_at
    jsonb checks
    jsonb facts
    integer expected_ports
    timestamptz software_checked_at
  }
  asset_scans {
    uuid id PK
    uuid asset_id FK
    varchar kind
    varchar status
    uuid requested_by FK
    uuid authorization_id
    jsonb result
    text error
    timestamptz queued_at
    timestamptz started_at
    timestamptz finished_at
  }
  asset_changes {
    bigint id PK
    uuid asset_id FK
    uuid scan_id FK
    varchar field
    jsonb old_value
    jsonb new_value
    timestamptz changed_at
  }
  asset_software {
    uuid id PK
    uuid asset_id FK
    varchar ecosystem
    varchar name
    varchar version
    varchar source
  }
  vulnerabilities {
    varchar cve_id PK
    text description
    varchar cvss_version
    numeric cvss_score
    varchar cvss_vector
    varchar cvss_source
    varchar severity
    numeric epss
    date known_exploited_since
    varchar nvd_status
    timestamptz published_at
    timestamptz modified_at
    jsonb source_refs
    varchar title
  }
  vulnerability_affected {
    bigint id PK
    varchar cve_id FK
    varchar source
    varchar ecosystem
    varchar name
    varchar introduced
    varchar fixed
    varchar last_affected
  }
  asset_vulnerabilities {
    uuid id PK
    uuid asset_id FK
    varchar cve_id FK
    varchar matched_on
    varchar confidence
    varchar status
    smallint priority_score
    jsonb priority_reason
    uuid assignee_id FK
    date due_on
    timestamptz first_seen_at
    timestamptz closed_at
    text fix
  }
  asset_vulnerability_history {
    bigint id PK
    uuid asset_vulnerability_id FK
    varchar from_status
    varchar to_status
    text note
    uuid actor_id FK
    timestamptz changed_at
  }
  asset_links {
    uuid id PK
    uuid from_asset_id FK
    uuid to_asset_id FK
    varchar relation
    varchar weakness
    varchar note
    varchar fix
    varchar source
  }
```

Links to other diagrams: `asset_vulnerabilities` to `organization_members`, `assets` to `organization_members`.

### Detection

```mermaid
erDiagram
  detection_rules ||--o{ detection_suppressions : "rule_code"
  alerts ||--o{ detections : "alert_id"
  ml_models ||--o{ anomalies : "model_id"
  alerts ||--o{ anomalies : "alert_id"
  alerts ||--o{ alert_events : "alert_id"
  log_sources {
    uuid id PK
    varchar name
    varchar kind
    varchar timezone
    char key_hash
    varchar key_prefix
    boolean is_active
    timestamptz last_seen_at
  }
  security_events {
    uuid id PK
    timestamptz occurred_at PK
    timestamptz received_at
    char dedupe_key
    uuid source_id
    varchar source_kind
    varchar category
    varchar action
    varchar outcome
    varchar host
    varchar username
    inet source_ip
    char source_country
    inet destination_ip
    integer destination_port
    varchar process
    text command
    bigint bytes_out
    text message
    text raw
    jsonb attributes
  }
  threat_indicators {
    uuid id PK
    varchar kind
    varchar value
    varchar source
    smallint confidence
    timestamptz first_seen_at
    timestamptz expires_at
  }
  detection_rules {
    varchar rule_code PK
    boolean enabled
    varchar severity
    jsonb parameters
  }
  detection_suppressions {
    uuid id PK
    varchar rule_code FK
    varchar field
    varchar value
    text reason
    uuid created_by FK
    timestamptz expires_at
  }
  ml_models {
    uuid id PK
    varchar name
    varchar version
    varchar algorithm
    varchar dataset
    char dataset_hash
    char artifact_hash
    jsonb metrics
    varchar status
    timestamptz trained_at
  }
  detections {
    uuid id PK
    varchar rule_code
    varchar entity
    varchar severity
    varchar title
    text explanation
    text techniques
    jsonb evidence
    uuid event_ids
    timestamptz detected_at
    uuid alert_id FK
  }
  anomalies {
    uuid id PK
    uuid model_id FK
    varchar entity
    numeric score
    varchar uncertainty
    jsonb contributions
    jsonb context
    text next_steps
    uuid event_ids
    timestamptz detected_at
    varchar feedback
    uuid alert_id FK
  }
  alerts {
    uuid id PK
    varchar origin
    varchar rule_code
    varchar certainty
    varchar title
    text explanation
    varchar severity
    varchar status
    varchar entity
    text techniques
    uuid asset_id FK
    uuid incident_id FK
    uuid assignee_id FK
    integer event_count
    timestamptz first_seen_at
    timestamptz last_seen_at
    timestamptz acknowledged_at
    timestamptz closed_at
    text closed_reason
    text correlation_keys
    text next_steps
    jsonb evidence
  }
  alert_events {
    uuid alert_id PK
    uuid event_id PK
    timestamptz occurred_at
    jsonb snapshot
  }
```

Links to other diagrams: `alerts` to `assets`, `alerts` to `incidents`, `alerts` to `organization_members`.

### Incident response

```mermaid
erDiagram
  incidents ||--o{ incident_timeline : "incident_id"
  incidents ||--o{ incident_evidence : "incident_id"
  incidents ||--o{ response_actions : "incident_id"
  response_playbooks ||--o{ response_actions : "playbook_id"
  incidents {
    uuid id PK
    integer number
    varchar title
    text summary
    varchar severity
    varchar status
    varchar origin
    uuid assignee_id FK
    uuid created_by FK
    text resolution
    timestamptz resolved_at
    varchar playbook_code
  }
  incident_timeline {
    bigint id PK
    uuid incident_id FK
    varchar kind
    text body
    uuid actor_id FK
    timestamptz occurred_at
  }
  incident_evidence {
    uuid id PK
    uuid incident_id FK
    varchar filename
    varchar media_type
    bigint size_bytes
    char sha256
    varchar storage_key
    text description
    uuid added_by FK
    timestamptz added_at
  }
  response_playbooks {
    uuid id PK
    varchar code
    varchar name
    text description
    jsonb steps
    integer version
  }
  response_actions {
    uuid id PK
    uuid incident_id FK
    uuid playbook_id FK
    varchar action_type
    jsonb parameters
    char parameters_hash
    text impact
    varchar status
    uuid proposed_by FK
    timestamptz proposed_at
    uuid decided_by FK
    timestamptz decided_at
    timestamptz expires_at
    timestamptz finished_at
    jsonb result
    varchar title
    varchar target
  }
```

Links to other diagrams: `incidents` to `organization_members`.

### Cloud and attack graph

```mermaid
erDiagram
  cloud_accounts ||--o{ cloud_resources : "cloud_account_id"
  cloud_accounts ||--o{ cloud_findings : "cloud_account_id"
  cloud_resources ||--o{ cloud_findings : "cloud_resource_id"
  attack_graph_nodes ||--o{ attack_graph_edges : "from_node_id"
  attack_graph_nodes ||--o{ attack_graph_edges : "to_node_id"
  attack_graph_nodes ||--o{ attack_paths : "entry_node_id"
  attack_graph_nodes ||--o{ attack_paths : "target_node_id"
  cloud_accounts {
    uuid id PK
    varchar provider
    varchar account_ref
    varchar display_name
    varchar role_arn
    uuid external_id
    text regions
    varchar status
    text last_error
    timestamptz last_assessed_at
    jsonb checks
  }
  cloud_resources {
    uuid id PK
    uuid cloud_account_id FK
    uuid asset_id FK
    varchar arn
    varchar resource_type
    varchar region
    jsonb configuration
    timestamptz first_seen_at
    timestamptz last_seen_at
  }
  cloud_findings {
    uuid id PK
    uuid cloud_account_id FK
    uuid cloud_resource_id FK
    varchar check_code
    varchar severity
    varchar status
    varchar title
    jsonb evidence
    text remediation
    timestamptz first_seen_at
    timestamptz last_seen_at
    timestamptz resolved_at
    varchar category
    varchar resource
    varchar region
  }
  attack_graph_nodes {
    uuid id PK
    varchar kind
    varchar external_key
    varchar label
    uuid asset_id FK
    boolean is_entry_point
    smallint value
    jsonb properties
    timestamptz observed_at
  }
  attack_graph_edges {
    uuid id PK
    uuid from_node_id FK
    uuid to_node_id FK
    varchar relation
    varchar weakness
    numeric difficulty
    jsonb evidence
    timestamptz observed_at
  }
  attack_paths {
    uuid id PK
    uuid entry_node_id FK
    uuid target_node_id FK
    uuid edge_ids
    smallint risk_score
    jsonb explanation
    char fingerprint
    varchar status
    timestamptz first_seen_at
    timestamptz last_seen_at
  }
```

Links to other diagrams: `attack_graph_nodes` to `assets`, `cloud_resources` to `assets`.

### AI analyst, compliance and reporting

```mermaid
erDiagram
  ai_conversations ||--o{ ai_messages : "conversation_id"
  compliance_frameworks ||--o{ compliance_controls : "framework_code"
  compliance_controls ||--o{ compliance_assessments : "control_id"
  compliance_assessments ||--o{ compliance_evidence : "assessment_id"
  ai_conversations {
    uuid id PK
    uuid user_id FK
    varchar title
    integer questions
  }
  ai_messages {
    uuid id PK
    uuid conversation_id FK
    varchar author
    jsonb content
    varchar provider
    varchar model
    integer input_tokens
    integer output_tokens
  }
  ai_chunks {
    uuid id PK
    varchar record_type
    varchar record_id
    varchar required_permission FK
    text body
    vector embedding
    varchar embedding_model
  }
  compliance_frameworks {
    varchar code PK
    varchar name
    varchar version
    text licence_note
  }
  compliance_controls {
    uuid id PK
    varchar framework_code FK
    varchar reference
    text summary
    varchar verification
    text check_codes
    varchar area
  }
  compliance_assessments {
    uuid id PK
    uuid control_id FK
    varchar automated_result
    varchar human_result
    uuid reviewed_by FK
    timestamptz reviewed_at
    text note
  }
  compliance_evidence {
    uuid id PK
    uuid assessment_id FK
    varchar origin
    varchar title
    jsonb detail
    varchar storage_key
    char sha256
    timestamptz collected_at
    date valid_until
    uuid added_by FK
  }
  reports {
    uuid id PK
    varchar kind
    jsonb parameters
    varchar status
    varchar storage_key
    char sha256
    uuid requested_by FK
    timestamptz finished_at
    varchar title
    jsonb body
  }
  notifications {
    uuid id PK
    uuid user_id FK
    varchar kind
    varchar title
    varchar link
    timestamptz read_at
  }
  security_score_settings {
    jsonb weights
    uuid updated_by FK
  }
  security_score_snapshots {
    bigint id PK
    smallint score
    smallint coverage
    jsonb factors
    varchar formula_version
    timestamptz calculated_at
  }
```

Links to other diagrams: `ai_chunks` to `permissions`, `ai_conversations` to `organization_members`, `notifications` to `organization_members`.
<!-- /diagrams -->
