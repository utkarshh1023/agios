package com.aegisone.threatmonitoring;

import com.aegisone.audit.Audit;
import com.aegisone.notifications.Notifier;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Sql;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Alerts, and how detections become alerts. */
@Service
public class AlertService {
    /** Published inside the transaction that created or extended an alert. Incidents listen to it. */
    public record Raised(UUID alert) {}

    static final String OPEN = "('open', 'acknowledged')";
    private static final String VIEW = """
        SELECT a.id, a.origin, a.rule_code, a.certainty, a.title, a.explanation, a.severity, a.status, a.entity, a.techniques, (SELECT jsonb_build_object('id', s.id, 'name', s.name) FROM assets s WHERE s.id = a.asset_id) AS asset,
               a.incident_id, (SELECT number FROM incidents i WHERE i.id = a.incident_id) AS incident_number, a.event_count, a.first_seen_at, a.last_seen_at, %s AS assignee, a.next_steps, a.closed_reason FROM alerts a""".formatted(Sql.person("a.assignee_id"));

    private final Db db;
    private final RuleCatalog rules;
    private final Audit audit;
    private final Notifier notifier;
    private final ApplicationEventPublisher events;
    private final Jobs jobs;

    AlertService(Db db, RuleCatalog rules, Audit audit, Notifier notifier, ApplicationEventPublisher events, Jobs jobs) { this.db = db; this.rules = rules; this.audit = audit; this.notifier = notifier; this.events = events; this.jobs = jobs; }

    private Row dress(Row a) { return a.with("techniques", rules.techniques((List<?>) a.get("techniques"))); }

    @Transactional(readOnly = true)
    public Map<String, Object> list(String q, String severity, String status, String origin, Integer limit, String cursor) {
        var page = db.page(VIEW + " WHERE (a.title ILIKE :q OR a.entity ILIKE :q) AND (cardinality(cast(:severity AS text[])) = 0 OR a.severity = ANY (cast(:severity AS text[]))) AND (cardinality(cast(:origin AS text[])) = 0 OR a.origin = ANY (cast(:origin AS text[])))"
            + ("all".equals(status) ? "" : status == null || status.isEmpty() ? " AND a.status IN " + OPEN : " AND a.status = ANY (cast(:status AS text[]))"),
            "last_seen_at DESC, id", limit, cursor, "q", Db.like(q), "severity", Db.set(severity), "status", Db.set(status), "origin", Db.set(origin));
        ((List<?>) page.get("items")).forEach(a -> dress((Row) a));
        return page;
    }

    @Transactional(readOnly = true)
    public List<Row> of(UUID incident) { return db.list(VIEW + " WHERE a.incident_id = :i ORDER BY a.first_seen_at", "i", incident).stream().map(this::dress).toList(); }

    @Transactional(readOnly = true)
    public List<Row> recent(int n) { return db.list(VIEW + " ORDER BY a.last_seen_at DESC LIMIT :n", "n", n).stream().map(this::dress).toList(); }

    @Transactional(readOnly = true)
    public Row detail(UUID id) {
        var a = dress(db.find(VIEW + " WHERE a.id = :id", "id", id).orElseThrow(() -> ApiException.missing("Alert")));
        a.put("events", db.list("SELECT snapshot FROM alert_events WHERE alert_id = :id ORDER BY occurred_at DESC LIMIT 100", "id", id).stream().map(r -> r.get("snapshot")).toList());
        a.put("false_positives", a.get("rule_code") == null ? null : rules.get(a.text("rule_code")).get("false_positives"));
        a.put("anomaly", db.find("SELECT m.name || ' ' || m.version AS model, x.score, x.uncertainty, x.contributions FROM anomalies x JOIN ml_models m ON m.id = x.model_id WHERE x.alert_id = :id ORDER BY x.detected_at DESC LIMIT 1", "id", id).orElse(null));
        return a;
    }

    @Transactional
    public Row change(UUID id, String status, String reason) {
        var a = db.find("SELECT title, status FROM alerts WHERE id = :id FOR UPDATE", "id", id).orElseThrow(() -> ApiException.missing("Alert"));
        boolean closing = List.of("resolved", "false_positive").contains(status);
        if (closing && (reason == null || reason.isBlank())) throw ApiException.invalid("A reason is required.");
        if (!closing && !List.of("open", "acknowledged").contains(a.text("status"))) throw ApiException.conflict("A closed alert stays closed. If it happens again, a new one appears.");
        db.change("UPDATE alerts SET status = :s, closed_reason = :r, closed_at = CASE WHEN :c THEN now() END, acknowledged_at = coalesce(acknowledged_at, now()), assignee_id = coalesce(assignee_id, app.current_user_id()) WHERE id = :id", "id", id, "s", status, "r", closing ? reason.strip() : null, "c", closing);
        db.change("UPDATE anomalies SET feedback = CASE WHEN :s = 'false_positive' THEN 'false_positive' ELSE 'useful' END WHERE alert_id = :id AND :c", "id", id, "s", status, "c", closing);
        audit.log("alert.status_changed", a.text("title"), Map.of("to", status));
        notifier.changed();
        return detail(id);
    }

    /** An alert that does not come from a detection rule. An open one about the same thing is extended. */
    @Transactional(propagation = Propagation.MANDATORY)
    public UUID raise(String origin, String certainty, String severity, String title, String explanation, String entity, UUID asset, List<String> keys, List<String> steps) {
        var open = db.find("UPDATE alerts SET last_seen_at = now(), explanation = :x, event_count = event_count + 1 WHERE origin = :o AND entity = :e AND status IN " + OPEN + " RETURNING id", "o", origin, "e", entity, "x", explanation);
        if (open.isPresent()) return open.get().id("id");
        var id = db.one("""
            INSERT INTO alerts (organization_id, origin, certainty, title, explanation, severity, entity, asset_id, event_count, first_seen_at, last_seen_at, correlation_keys, next_steps)
            VALUES (app.current_org(), :o, :c, :t, :x, :s, :e, :a, 1, now(), now(), :k, :n) RETURNING id""",
            "o", origin, "c", certainty, "t", cut(title), "x", explanation, "s", severity, "e", cut(entity), "a", asset, "k", keys.toArray(String[]::new), "n", steps.toArray(String[]::new)).id("id");
        announce(id, severity, title);
        events.publishEvent(new Raised(id));
        return id;
    }

    private void announce(UUID id, String severity, String title) {
        if (List.of("critical", "high").contains(severity)) notifier.tell("alert", title, "/threats/" + id, "alerts:write", false); else notifier.changed();
    }

    private static String[] strings(Object list) { return ((List<?>) list).stream().map(String::valueOf).toArray(String[]::new); }
    private static String cut(String s) { return s.length() > 300 ? s.substring(0, 299) + "…" : s; }

    @Scheduled(fixedDelay = 2000)
    public void collect() { if (jobs.enabled()) take(); }

    /** Turns new detections into alerts, for every organization that has some. */
    public void take() { jobs.each("organizations_with_detections", org -> { detections(); anomalies(); }); }

    private void detections() {
        for (var d : db.list("SELECT * FROM detections WHERE alert_id IS NULL ORDER BY detected_at LIMIT 200 FOR UPDATE SKIP LOCKED")) {
            var ids = strings(d.get("event_ids"));
            var evidence = (Map<?, ?>) d.get("evidence");
            // An address that tried many accounts must not be pinned on whichever account came last.
            boolean many = evidence.get("accounts_tried") instanceof List<?> l && l.size() > 1;
            var facts = db.one("""
                SELECT min(occurred_at) AS first, max(occurred_at) AS last, count(*)::int AS n, (array_agg(host) FILTER (WHERE host IS NOT NULL))[1] AS host,
                       array_remove(array_agg(DISTINCT 'ip:' || host(source_ip)), NULL) || array_remove(array_agg(DISTINCT 'host:' || host), NULL) || CASE WHEN :many THEN '{}' ELSE array_remove(array_agg(DISTINCT 'user:' || username), NULL) END AS keys
                FROM security_events WHERE id = ANY (cast(:ids AS uuid[]))""", "ids", ids, "many", many);
            if (facts.number("n") == 0) { facts.put("first", d.get("detected_at")); facts.put("last", d.get("detected_at")); facts.put("keys", List.of()); } // the events are past their retention
            var severity = d.text("severity");
            var old = db.find("SELECT id, severity FROM alerts WHERE rule_code = :r AND entity = :e AND status IN " + OPEN + " FOR UPDATE", "r", d.text("rule_code"), "e", d.text("entity"));
            var values = new Object[]{"id", old.map(o -> o.id("id")).orElse(null), "r", d.text("rule_code"), "t", d.text("title"), "x", d.text("explanation"), "s", severity, "e", d.text("entity"), "tech", strings(d.get("techniques")), "ev", evidence,
                "host", facts.text("host"), "first", facts.get("first"), "last", facts.get("last"), "k", strings(facts.get("keys")), "n", STEPS.getOrDefault(d.text("rule_code"), new String[0])};
            var id = old.isPresent() ? db.one("""
                UPDATE alerts SET explanation = :x, evidence = cast(:ev AS jsonb), first_seen_at = least(first_seen_at, :first), last_seen_at = greatest(last_seen_at, :last), techniques = ARRAY(SELECT DISTINCT unnest(techniques || cast(:tech AS text[]))),
                  correlation_keys = ARRAY(SELECT DISTINCT unnest(correlation_keys || cast(:k AS text[]))), severity = CASE WHEN %1$s < %2$s THEN :s ELSE severity END, title = CASE WHEN %1$s < %2$s THEN :t ELSE title END
                WHERE id = :id RETURNING id""".formatted(Sql.rank(":s"), Sql.rank("severity")), values).id("id") : db.one("""
                INSERT INTO alerts (organization_id, origin, rule_code, certainty, title, explanation, severity, entity, techniques, evidence, asset_id, first_seen_at, last_seen_at, correlation_keys, next_steps)
                VALUES (app.current_org(), 'rule', :r, 'confirmed', :t, :x, :s, :e, cast(:tech AS text[]), cast(:ev AS jsonb), (SELECT id FROM assets WHERE lower(name) = lower(:host) AND archived_at IS NULL LIMIT 1), :first, :last, cast(:k AS text[]), :n) RETURNING id""", values).id("id");
            attach(id, ids);
            db.change("UPDATE detections SET alert_id = :a WHERE id = :id", "id", d.id("id"), "a", id);
            if (old.isEmpty()) announce(id, severity, d.text("title"));
            events.publishEvent(new Raised(id));
        }
    }

    private void anomalies() {
        for (var x : db.list("SELECT x.*, m.status AS model_status FROM anomalies x JOIN ml_models m ON m.id = x.model_id WHERE x.alert_id IS NULL AND m.status = 'active' ORDER BY x.detected_at LIMIT 100 FOR UPDATE OF x SKIP LOCKED")) {
            var who = x.text("entity").replaceFirst("^user:", "");
            var id = raise("anomaly", "potential", "medium", "Unusual sign-in for " + who, "This sign-in differs from what is usual for " + who + ". Unusual does not mean harmful.", x.text("entity"), null, List.of(x.text("entity")), ((List<?>) x.get("next_steps")).stream().map(String::valueOf).toList());
            attach(id, strings(x.get("event_ids")));
            db.change("UPDATE anomalies SET alert_id = :a WHERE id = :id", "id", x.id("id"), "a", id);
        }
    }

    /** Copies the events into the alert, so the evidence outlives the retention of events. */
    private void attach(UUID alert, String[] ids) {
        db.change("""
            INSERT INTO alert_events (organization_id, alert_id, event_id, occurred_at, snapshot)
            SELECT organization_id, :a, id, occurred_at, jsonb_build_object('id', id, 'occurred_at', to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), 'source_kind', source_kind, 'category', category, 'action', action, 'outcome', outcome, 'host', host, 'username', username,
                   'source_ip', host(source_ip), 'source_country', source_country, 'message', message, 'raw', raw) FROM security_events WHERE id = ANY (cast(:ids AS uuid[])) ON CONFLICT DO NOTHING""", "a", alert, "ids", ids);
        db.change("UPDATE alerts SET event_count = (SELECT count(*) FROM alert_events WHERE alert_id = :a) WHERE id = :a", "a", alert);
    }

    private static final Map<String, String[]> STEPS = Map.ofEntries(
        Map.entry("AUTH-001", new String[]{"Check each account it tried for a later successful sign-in."}),
        Map.entry("AUTH-002", new String[]{"Ask the account owner whether they are locked out.", "If not, check the addresses that tried."}),
        Map.entry("AUTH-003", new String[]{"Confirm that none of the accounts signed in afterwards."}),
        Map.entry("AUTH-004", new String[]{"Treat the account as compromised until proven otherwise.", "Check what it did after it signed in."}),
        Map.entry("AUTH-005", new String[]{"Ask the person through a known channel whether it was them.", "If not, reset the password and end all sessions."}),
        Map.entry("AUTH-007", new String[]{"Look at where the sign-ins come from, and whether any succeeded.", "Ask the account owner about new scripts or devices."}),
        Map.entry("DATA-001", new String[]{"Ask the person, or their manager, whether this work was planned.", "Look at which files or records were opened.", "If nobody can explain it, end the sessions and limit the access."}),
        Map.entry("NET-001", new String[]{"Check whether any scanned port accepted a connection."}),
        Map.entry("NET-002", new String[]{"Find out which files the sending process read.", "Check the destination address on other systems too."}),
        Map.entry("PRIV-001", new String[]{"Ask who approved this change.", "Undo it if nobody did."}),
        Map.entry("PROC-001", new String[]{"Isolate the system from the network.", "Keep its memory and disk before restarting it."}));
}
