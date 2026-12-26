package com.aegisone.dashboard;

import com.aegisone.audit.Audit;
import com.aegisone.incidents.IncidentService;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Sql;
import com.aegisone.platform.Words;
import com.aegisone.threatmonitoring.AlertService;
import com.aegisone.vulnerabilities.Scoring;
import com.aegisone.vulnerabilities.VulnerabilityService;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@Transactional(readOnly = true)
public class DashboardService {
    private static final Map<String, String> ACTIVITY = Map.ofEntries(Map.entry("session.started", "signed in"), Map.entry("incident.created", "opened"), Map.entry("incident.note_added", "added a note to"), Map.entry("incident.assigned", "assigned"),
        Map.entry("incident.status_changed", "changed the status of"), Map.entry("incident.evidence_added", "added evidence to"), Map.entry("action.proposed", "proposed a response for"), Map.entry("action.approved", "approved a response for"), Map.entry("action.rejected", "rejected a response for"),
        Map.entry("action.completed", "carried out a response for"), Map.entry("vulnerability.status_changed", "updated"), Map.entry("member.role_changed", "changed the role of"), Map.entry("rule.changed", "changed the rule"), Map.entry("asset.created", "added"), Map.entry("asset.check_started", "started a check of"),
        Map.entry("alert.status_changed", "handled"), Map.entry("domain.verified", "verified"), Map.entry("report.created", "created the report"));

    private final Db db;
    private final VulnerabilityService vulnerabilities;
    private final AlertService alerts;
    private final IncidentService incidents;
    private final Audit audit;
    private final Jobs jobs;

    DashboardService(Db db, VulnerabilityService vulnerabilities, AlertService alerts, IncidentService incidents, Audit audit, Jobs jobs) { this.db = db; this.vulnerabilities = vulnerabilities; this.alerts = alerts; this.incidents = incidents; this.audit = audit; this.jobs = jobs; }

    private Map<String, Integer> counts(String sql) { var m = new HashMap<String, Integer>(); db.list(sql).forEach(r -> m.put(r.text("k"), r.number("n"))); return m; }
    private static int total(Map<String, Integer> m) { return m.values().stream().mapToInt(i -> i).sum(); }

    private Map<String, Integer> weights() {
        var w = new LinkedHashMap<>(Scoring.WEIGHTS);
        db.find("SELECT weights FROM security_score_settings").ifPresent(r -> ((Map<?, ?>) r.get("weights")).forEach((k, v) -> w.put((String) k, ((Number) v).intValue())));
        return w;
    }

    /** Everything is counted from stored records at this moment. An area without data is null, never "perfect". */
    public Map<String, Object> score() {
        var open = counts("SELECT priority_reason ->> 'band' AS k, count(*)::int AS n FROM asset_vulnerabilities WHERE status IN ('open', 'in_progress') GROUP BY 1");
        var late = counts("SELECT priority_reason ->> 'band' AS k, count(*)::int AS n FROM asset_vulnerabilities WHERE status IN ('open', 'in_progress') AND due_on < current_date GROUP BY 1");
        var cases = counts("SELECT 'incident_' || severity AS k, count(*)::int AS n FROM incidents WHERE status IN ('open', 'investigating', 'contained') GROUP BY 1");
        var loose = counts("SELECT 'alert_' || severity AS k, count(*)::int AS n FROM alerts WHERE status IN ('open', 'acknowledged') AND certainty = 'confirmed' AND incident_id IS NULL GROUP BY 1");
        var passed = counts("SELECT c ->> 'severity' AS k, count(*)::int AS n FROM assets a, jsonb_array_elements(a.checks) c WHERE a.archived_at IS NULL AND (c ->> 'passed')::boolean GROUP BY 1");
        var failed = counts("SELECT c ->> 'severity' AS k, count(*)::int AS n FROM assets a, jsonb_array_elements(a.checks) c WHERE a.archived_at IS NULL AND NOT (c ->> 'passed')::boolean GROUP BY 1");
        var good = counts("SELECT c ->> 'severity' AS k, sum((c ->> 'passed')::int)::int AS n FROM cloud_accounts a, jsonb_array_elements(a.checks) c GROUP BY 1");
        var bad = counts("SELECT c ->> 'severity' AS k, sum((c ->> 'failed')::int)::int AS n FROM cloud_accounts a, jsonb_array_elements(a.checks) c GROUP BY 1");
        var facts = db.one("""
            SELECT (SELECT count(*)::int FROM assets WHERE archived_at IS NULL) AS assets, EXISTS (SELECT 1 FROM assets WHERE archived_at IS NULL AND software_checked_at IS NOT NULL) AS software, EXISTS (SELECT 1 FROM log_sources WHERE is_active) AS sources,
                   avg(u.mfa_enabled::int)::float8 AS mfa, coalesce(avg(u.mfa_enabled::int) FILTER (WHERE m.role_code IN ('OWNER', 'SECURITY_ADMIN')), 1)::float8 AS admins, avg((u.last_login_at > now() - interval '90 days')::int)::float8 AS recent
            FROM organization_members m JOIN users u ON u.id = m.user_id WHERE m.organization_id = app.current_org() AND m.status = 'active'""");
        double mfa = facts.get("mfa") == null ? 0 : (Double) facts.get("mfa"), recent = facts.get("recent") == null ? 0 : (Double) facts.get("recent");
        var factors = new LinkedHashMap<String, Double>();
        factors.put("vulnerabilities", facts.is("software") ? Scoring.vulnerabilities(open, late, facts.number("assets")) : null);
        var threats = new HashMap<>(cases);
        threats.putAll(loose);
        factors.put("threats", facts.is("sources") ? Scoring.threats(threats) : null);
        factors.put("exposure", Scoring.checks(passed, failed));
        factors.put("cloud", Scoring.checks(good, bad));
        factors.put("access", 60 * mfa + 20 * (Double) facts.get("admins") + 20 * recent);
        var weights = weights();
        var result = Scoring.posture(factors, cases.containsKey("incident_critical"), weights);
        var explain = new LinkedHashMap<String, String>();
        explain.put("vulnerabilities", factors.get("vulnerabilities") == null ? "Not measured. Add the software your systems use." : Words.plural(total(open), "open vulnerability", "open vulnerabilities") + ", " + total(late) + " overdue.");
        explain.put("threats", factors.get("threats") == null ? "Not measured. Connect a log source." : Words.plural(total(cases), "open incident") + " and " + Words.plural(total(loose), "other confirmed alert") + ".");
        explain.put("exposure", factors.get("exposure") == null ? "Not measured. Add and verify a domain." : total(passed) + " of " + (total(passed) + total(failed)) + " checks passed on internet-facing systems.");
        explain.put("cloud", factors.get("cloud") == null ? "Not measured. Connect an AWS account." : Words.plural(total(bad), "problem") + " found in AWS.");
        explain.put("access", Math.round(mfa * 100) + "% of members use two-step sign-in.");
        result.put("factors", factors);
        result.put("weights", weights);
        result.put("explain", explain);
        return result;
    }

    @Transactional
    public Map<String, Object> setWeights(Map<String, Integer> weights) {
        if (!weights.keySet().equals(Scoring.WEIGHTS.keySet()) || weights.values().stream().anyMatch(w -> w == null || w < 0 || w > 100) || total(weights) != 100) throw ApiException.invalid("Give each of the five areas a weight. Together they must make 100.");
        db.change("INSERT INTO security_score_settings (organization_id, weights, updated_by) VALUES (app.current_org(), cast(:w AS jsonb), app.current_user_id()) ON CONFLICT (organization_id) DO UPDATE SET weights = excluded.weights, updated_by = excluded.updated_by, updated_at = now()", "w", weights);
        audit.log("score.weights_changed", null, Map.of("weights", db.json(weights)));
        return score();
    }

    private void step(List<Map<String, Object>> steps, Object id, String title, String why, String link, String severity) { steps.add(Map.of("id", String.valueOf(id), "title", title, "why", why == null ? "" : why, "link", link, "severity", severity)); }

    /** The few things that matter most now, each from a real record. */
    public List<Map<String, Object>> nextSteps() {
        var steps = new ArrayList<Map<String, Object>>();
        db.find("SELECT a.id, a.title, a.target, a.impact, a.incident_id, i.severity FROM response_actions a JOIN incidents i ON i.id = a.incident_id WHERE a.status = 'proposed' AND a.expires_at > now() ORDER BY " + Sql.rank("i.severity") + ", a.proposed_at LIMIT 1")
            .ifPresent(a -> step(steps, a.id("id"), "Decide: " + a.text("title").toLowerCase() + " (" + a.text("target") + ")", a.text("impact"), "/incidents/" + a.id("incident_id"), a.text("severity")));
        db.find("SELECT id, number, title, severity FROM incidents WHERE status IN ('open', 'investigating', 'contained') AND assignee_id IS NULL ORDER BY " + Sql.rank("severity") + ", number LIMIT 1")
            .ifPresent(i -> step(steps, i.id("id"), "Take over " + Words.incident(i.number("number")) + ": " + i.text("title"), "Nobody is responsible for it yet.", "/incidents/" + i.id("id"), i.text("severity")));
        vulnerabilities.open(1).forEach(f -> step(steps, f.id("id"), "Fix " + f.text("title") + " on " + ((Map<?, ?>) f.get("asset")).get("name"), f.text("fix"), "/vulnerabilities/" + f.id("id"), (String) ((Map<?, ?>) f.get("priority")).get("band")));
        db.find("SELECT a.id, a.name, c ->> 'severity' AS severity, c ->> 'code' AS code, c ->> 'detail' AS detail, c ->> 'fix' AS fix FROM assets a, jsonb_array_elements(a.checks) c WHERE a.archived_at IS NULL AND NOT (c ->> 'passed')::boolean AND c ->> 'severity' IN ('critical', 'high') ORDER BY " + Sql.rank("c ->> 'severity'") + ", a.name LIMIT 1")
            .ifPresent(c -> step(steps, c.id("id") + c.text("code"), (c.text("code").startsWith("tls") ? "Check the encryption of " : "Check the settings of ") + c.text("name"), c.text("detail") + " " + c.text("fix"), "/attack-surface/" + c.id("id"), c.text("severity")));
        db.find("SELECT id, resource, title, remediation, severity FROM cloud_findings WHERE status = 'open' AND severity IN ('critical', 'high') ORDER BY " + Sql.rank("severity") + ", first_seen_at LIMIT 1")
            .ifPresent(c -> step(steps, c.id("id"), "Change " + c.text("resource") + " in AWS", c.text("title") + " " + c.text("remediation"), "/cloud", c.text("severity")));
        var has = db.one("SELECT EXISTS (SELECT 1 FROM assets WHERE archived_at IS NULL) AS assets, EXISTS (SELECT 1 FROM log_sources) AS sources, EXISTS (SELECT 1 FROM cloud_accounts) AS cloud");
        if (!has.is("assets")) step(steps, "assets", "Add your first system", "Start with the domain your customers use.", "/attack-surface", "low");
        if (!has.is("sources")) step(steps, "sources", "Connect a log source", "AEGIS ONE can then watch for attacks.", "/settings/sources", "low");
        if (!has.is("cloud")) step(steps, "cloud", "Connect your AWS account", "Read-only access is enough.", "/cloud", "low");
        return steps.stream().sorted(java.util.Comparator.comparingInt(s -> List.of("critical", "high", "medium", "low").indexOf((String) s.get("severity")))).limit(3).toList();
    }

    public Map<String, Object> overview() {
        var o = new LinkedHashMap<String, Object>();
        o.put("updated_at", Instant.now());
        o.put("score", score());
        o.put("previous_score", db.find("SELECT score FROM security_score_snapshots WHERE calculated_at < now() - interval '6 days' ORDER BY calculated_at DESC LIMIT 1").map(r -> r.get("score")).orElse(null));
        var n = db.one("""
            SELECT (SELECT count(*)::int FROM alerts WHERE status IN ('open', 'acknowledged') AND severity IN ('critical', 'high')) AS active_threats, (SELECT count(*)::int FROM assets WHERE archived_at IS NULL) AS monitored_assets,
                   (SELECT count(*)::int FROM incidents WHERE status IN ('open', 'investigating', 'contained') AND severity = 'critical') AS critical_incidents, (SELECT count(*)::int FROM incidents WHERE status IN ('open', 'investigating', 'contained')) AS open_incidents""");
        o.putAll(n);
        var v = vulnerabilities.summary();
        o.put("vulnerabilities_by_band", v.get("by_band"));
        o.put("open_vulnerabilities", ((Map<?, ?>) v.get("by_band")).values().stream().mapToInt(x -> (Integer) x).sum());
        o.put("overdue_vulnerabilities", v.get("overdue"));
        var status = new LinkedHashMap<String, Integer>(Map.of("healthy", 0, "attention", 0, "at_risk", 0, "unknown", 0));
        status.putAll(counts("SELECT status AS k, count(*)::int AS n FROM asset_overview GROUP BY 1"));
        o.put("assets_by_status", status);
        o.put("recent_incidents", incidents.recent(4));
        o.put("recent_alerts", alerts.recent(5));
        o.put("next_steps", nextSteps());
        o.put("activity", db.list("SELECT id, occurred_at, actor_label, action, target_id FROM audit_logs WHERE outcome = 'success' AND actor_id IS NOT NULL ORDER BY id DESC LIMIT 5").stream().map(e -> {
            var verb = ACTIVITY.getOrDefault(e.text("action"), Words.human(e.text("action").replace('.', ' ')).toLowerCase());
            return Map.of("id", String.valueOf(e.get("id")), "at", e.get("occurred_at"), "actor", e.text("actor_label"), "text", verb + (e.text("target_id") == null ? "" : " " + e.text("target_id")));
        }).toList());
        return o;
    }

    /** New alerts and received events, by hour for one day or by day otherwise. */
    public List<Row> trends(int days) {
        var unit = days == 1 ? "hour" : "day";
        return db.list("""
            SELECT s.at, coalesce(a.critical, 0)::int AS critical, coalesce(a.high, 0)::int AS high, coalesce(a.medium, 0)::int AS medium, coalesce(a.low, 0)::int AS low, coalesce(e.n, 0)::int AS events
            FROM generate_series(date_trunc('%1$s', now(), 'UTC') - cast(:back AS interval), date_trunc('%1$s', now(), 'UTC'), interval '1 %1$s') AS s(at)
            LEFT JOIN (SELECT date_trunc('%1$s', first_seen_at, 'UTC') AS at, count(*) FILTER (WHERE severity = 'critical') AS critical, count(*) FILTER (WHERE severity = 'high') AS high, count(*) FILTER (WHERE severity = 'medium') AS medium, count(*) FILTER (WHERE severity = 'low') AS low
                       FROM alerts WHERE first_seen_at > now() - interval '32 days' GROUP BY 1) a USING (at)
            LEFT JOIN (SELECT date_trunc('%1$s', occurred_at, 'UTC') AS at, count(*) AS n FROM security_events WHERE occurred_at > now() - cast(:back AS interval) - interval '1 day' GROUP BY 1) e USING (at) ORDER BY s.at""".formatted(unit),
            "back", days == 1 ? "23 hours" : (days - 1) + " days");
    }

    /** Keeps one score a day, so the console can show the change and explain an old score. */
    @Scheduled(cron = "0 45 0 * * *")
    @Transactional(propagation = org.springframework.transaction.annotation.Propagation.NOT_SUPPORTED)
    public void nightly() { if (jobs.mine("snapshots", 3600)) snapshots(); }

    @Transactional(propagation = org.springframework.transaction.annotation.Propagation.NOT_SUPPORTED)
    public void snapshots() {
        jobs.each("active_organizations", org -> {
            var s = score();
            db.change("INSERT INTO security_score_snapshots (organization_id, score, coverage, factors, formula_version) VALUES (app.current_org(), :s, :c, cast(:f AS jsonb), '1')", "s", s.get("score"), "c", s.get("coverage"), "f", Map.of("factors", s.get("factors"), "weights", s.get("weights"), "explain", s.get("explain")));
        });
    }
}
