/** Shapes of the API, as in contracts/ and docs/03-api.md. */
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'
export type Role = 'OWNER' | 'SECURITY_ADMIN' | 'ANALYST' | 'VIEWER'

export interface User { id: string; email: string; full_name: string; mfa_enabled: boolean; last_login_at?: string | null }
export interface Organization { id: string; name: string; slug: string; is_demo: boolean }
export interface Session { access_token: string; expires_in: number; user: User; organization: Organization | null; role: Role | null; permissions: string[]; organizations?: Organization[]; mfa_setup_required?: boolean }
export interface MfaChallenge { mfa_token: string; expires_in: number }
export interface Page<T> { items: T[]; next_cursor: string | null; total?: number }
export interface Person { id: string; full_name: string }

export type FactorKey = 'vulnerabilities' | 'threats' | 'exposure' | 'cloud' | 'access'
export interface Score { score: number | null; band: string; coverage: number; capped: boolean; factors: Record<FactorKey, number | null>; weights: Record<FactorKey, number>; explain: Record<FactorKey, string> }
export interface NextStep { id: string; title: string; why: string; link: string; severity: Severity }
export interface Activity { id: string; at: string; actor: string; text: string }
export interface Overview {
  updated_at: string; score: Score; previous_score: number | null
  active_threats: number; open_vulnerabilities: number; overdue_vulnerabilities: number; monitored_assets: number; critical_incidents: number; open_incidents: number
  vulnerabilities_by_band: Record<Severity, number>
  assets_by_status: Record<AssetStatus, number>
  recent_incidents: Incident[]; recent_alerts: Alert[]; next_steps: NextStep[]; activity: Activity[]
}
export interface TrendPoint { at: string; critical: number; high: number; medium: number; low: number; events: number }

export type AssetStatus = 'healthy' | 'attention' | 'at_risk' | 'unknown'
export interface QuietHours { enabled: boolean; start_hour: number; end_hour: number; timezone: string }
export interface Authorization { id: string; scope_kind: 'domain' | 'cidr'; scope_value: string; method: 'dns_txt' | 'cloud_account' | 'reviewed_letter'; status: 'pending' | 'verified' | 'revoked'; challenge: string | null; verified_at: string | null; expires_at: string | null }
export interface Asset {
  id: string; kind: string; name: string; address: string | null; environment: string; criticality: number; business_impact: number
  internet_exposed: boolean | null; owner: Person | null; authorization_id: string | null; source: string; tags: string[]
  risk_score: number; status: AssetStatus; open_findings: number; last_scanned_at: string | null
}
export interface AssetCheck { code: string; title: string; severity: Severity; passed: boolean; detail: string; fix: string }
export interface AssetDetail extends Asset {
  dns: { type: string; value: string }[]; tls: { issuer: string; subject: string; expires_at: string; protocols: string[] } | null
  services: { port: number; name: string; expected: boolean }[]; checks: AssetCheck[]
  software: { ecosystem: string; name: string; version: string }[]; changes: { at: string; field: string; from: string | null; to: string | null }[]
  findings: Finding[]; expected_ports: number[]; software_checked_at: string | null; links: AssetLink[]
  scans: { id: string; kind: string; status: 'queued' | 'running' | 'completed' | 'failed' | 'refused'; error: string | null; queued_at: string; finished_at: string | null }[]
}
export interface AssetLink { id: string; relation: string; weakness: Exclude<Weakness, 'vulnerable_dependency'> | null; note: string; fix: string; outgoing: boolean; asset_id: string; asset_name: string }

export interface Priority { score: number; band: Severity; due_in_days: number; severity_assumed: boolean; parts: Record<string, number> }
export interface Finding {
  id: string; cve_id: string; title: string; asset: { id: string; name: string; internet_exposed: boolean | null }; matched_on: string; confidence: 'confirmed' | 'potential'
  status: 'open' | 'in_progress' | 'remediated' | 'accepted_risk' | 'false_positive'; priority: Priority; cvss_score: number | null; epss: number | null; known_exploited: boolean
  assignee: Person | null; due_on: string; overdue: boolean; first_seen_at: string; closed_at: string | null
}
export interface FindingDetail extends Finding { description: string; cvss_vector: string | null; cvss_source: string | null; published_at: string; fix: string; references: string[]; history: { at: string; actor: string; from: string | null; to: string; note: string }[] }
export interface FindingSummary { by_band: Record<Severity, number>; overdue: number; known_exploited: number; fixed_30_days: number }

export interface Alert {
  id: string; origin: 'rule' | 'anomaly' | 'cloud' | 'surface'; rule_code: string | null; certainty: 'confirmed' | 'potential'; title: string; explanation: string; severity: Severity
  status: 'open' | 'acknowledged' | 'resolved' | 'false_positive'; entity: string; techniques: { id: string; name: string }[]; asset: { id: string; name: string } | null
  incident_id: string | null; incident_number: number | null; event_count: number; first_seen_at: string; last_seen_at: string; assignee: Person | null
}
export interface Anomaly { model: string; score: number; uncertainty: 'low' | 'medium' | 'high'; contributions: { feature: string; value: string; usual: string; share: number }[] }
export interface AlertDetail extends Alert { events: LogEvent[]; false_positives: string | null; next_steps: string[]; anomaly: Anomaly | null; closed_reason: string | null }
export interface LogEvent { id: string; occurred_at: string; source_kind: string; category: string; action: string; outcome: 'success' | 'failure' | 'unknown'; host: string | null; username: string | null; source_ip: string | null; source_country: string | null; message: string; raw: string }
export interface RuleParam { name: string; label: string; value: number; minimum: number; maximum: number }
export interface DetectionRule { code: string; name: string; description: string; severity: Severity; enabled: boolean; techniques: { id: string; name: string }[]; parameters: RuleParam[]; false_positives: string; alerts_30_days: number }
export interface Model { name: string; version: string; algorithm: string; status: 'candidate' | 'shadow' | 'active' | 'retired'; dataset: string; trained_at: string; metrics: { precision: number; recall: number; f1: number; false_positive_rate: number; test_events: number }; limits: string }

export interface GraphNode { id: string; kind: string; label: string; asset_id: string | null; is_entry_point: boolean; value: number; detail: string }
export type Weakness = 'excessive_permission' | 'public_exposure' | 'weak_access_control' | 'misconfiguration' | 'vulnerable_dependency'
export interface GraphEdge { id: string; from: string; to: string; relation: string; weakness: Weakness | null; difficulty: number; evidence: string; fix: string | null }
export interface Graph { nodes: GraphNode[]; edges: GraphEdge[]; collected_at: string }
export interface AttackPath { id: string; name: string; entry: GraphNode; target: GraphNode; edge_ids: string[]; steps: { edge: GraphEdge; from: GraphNode; to: GraphNode }[]; risk_score: number }
export interface PathReport { items: AttackPath[]; best_fix: { edge_ids: string[]; fix: string; removes: number } | null; complete?: boolean }

export type StatementKind = 'confirmed_finding' | 'potential_risk' | 'inference' | 'recommendation' | 'not_available'
export interface Source { type: string; id: string; label: string; link: string }
export interface Statement { kind: StatementKind; text: string; sources: Source[] }
export interface AiMessage { id: string; author: 'person' | 'analyst'; text: string | null; statements: Statement[]; provider: string | null; created_at: string }
export interface Conversation { id: string; title: string; updated_at: string; messages: AiMessage[] }
export interface AiUsage { provider: string; external: boolean; consent: boolean; questions_today: number; daily_limit: number; tokens_month: number }

export interface CloudAccount { id: string; account_ref: string; display_name: string; role_arn: string; regions: string[]; status: 'pending' | 'connected' | 'error' | 'disconnected'; last_error?: string | null; last_assessed_at: string | null; external_id: string; score: number | null; resources: number }
export interface CloudFinding { id: string; check_code: string; category: string; severity: Severity; status: 'open' | 'resolved' | 'accepted'; title: string; resource: string; region: string; evidence: Record<string, unknown>; remediation: string; first_seen_at: string; last_seen_at: string }
export interface CloudCheck { code: string; category: string; title: string; severity: Severity; passed: number; failed: number }
export interface CloudResource { id: string; arn: string; type: string; name: string; region: string; open_findings: number }

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed'
export interface Incident { id: string; number: number; title: string; summary: string; severity: Severity; status: IncidentStatus; origin: 'manual' | 'correlation'; assignee: Person | null; alert_count: number; created_at: string; updated_at: string; resolved_at: string | null; resolution: string | null }
export interface TimelineEntry { id: string; at: string; kind: string; actor: string | null; body: string }
export interface Evidence { id: string; filename: string; size_bytes: number; sha256: string; description: string; added_by: string; added_at: string }
export interface ResponseAction { id: string; action_type: string; title: string; target: string; impact: string; status: 'proposed' | 'approved' | 'rejected' | 'expired' | 'running' | 'succeeded' | 'failed'; proposed_by: string; proposed_at: string; decided_by: string | null; decided_at: string | null; expires_at: string; result: string | null }
export interface Playbook { code: string; name: string; description: string; steps: string[]; actions: { type: string; title: string; target: string; impact: string }[] }
export interface IncidentDetail extends Incident { alerts: Alert[]; timeline: TimelineEntry[]; evidence: Evidence[]; actions: ResponseAction[]; playbook: Playbook | null }

export interface Framework { code: string; name: string; version: string; available: boolean; note: string; met: number; not_met: number; to_review: number; not_applicable: number }
export interface Control { id: string; framework: string; reference: string; area: string; summary: string; verification: 'automated' | 'human' | 'both'; automated_result: 'pass' | 'fail' | 'no_data' | null; automated_detail: string | null; human_result: 'met' | 'not_met' | 'not_applicable' | null; reviewed_by: string | null; reviewed_at: string | null; note: string; status: 'met' | 'not_met' | 'to_review' | 'not_applicable'; evidence: { id: string; title: string; origin: 'automated' | 'uploaded'; collected_at: string }[]; fix_link: string | null }

export interface ReportBody { title: string; subtitle: string; sections: { heading: string; paragraphs?: string[]; table?: { head: string[]; rows: string[][] } }[] }
export interface Report { id: string; kind: 'executive' | 'vulnerability' | 'incident' | 'cloud' | 'compliance'; title: string; status: 'queued' | 'ready' | 'failed'; requested_by: string; created_at: string }

export interface Member { user: User; role: Role; status: 'active' | 'suspended'; joined_at: string }
export interface Invitation { id: string; email: string; role: Role; expires_at: string }
export interface AuditEntry { id: number; occurred_at: string; actor: string; action: string; target_id: string | null; outcome: 'success' | 'denied' | 'failure'; ip: string | null }
export interface Suppression { id: string; rule_code: string; field: string; value: string; reason: string; created_at: string }
export interface LogSource { id: string; name: string; kind: string; key_prefix: string; is_active: boolean; last_seen_at: string | null; events_24h: number }
export interface Notice { id: string; kind: string; title: string; link: string; created_at: string; read_at: string | null }
export interface SearchHit { type: string; title: string; detail: string; link: string }
