package com.aegisone.incidents;

import com.aegisone.audit.Audit;
import com.aegisone.authentication.AuthService;
import com.aegisone.notifications.Notifier;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Files;
import com.aegisone.platform.Sql;
import com.aegisone.threatmonitoring.AlertService;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
@Transactional
public class IncidentService {
    static final String OPEN = "('open', 'investigating', 'contained')";
    static final int RULES_FOR_AN_INCIDENT = 3;
    private static final String VIEW = """
        SELECT i.id, i.number, i.title, i.summary, i.severity, i.status, i.origin, %s AS assignee, (SELECT count(*)::int FROM alerts a WHERE a.incident_id = i.id) AS alert_count, i.created_at, i.updated_at, i.resolved_at, i.resolution FROM incidents i""".formatted(Sql.person("i.assignee_id"));
    static final List<Map<String, Object>> PLAYBOOKS = List.of(
        Map.of("code", "account-takeover", "name", "Stolen account", "description", "An outsider signed in with a real account.", "steps", List.of("Confirm with the account owner", "Block the account and end its sessions", "Review what the account did", "Remove anything it created", "Change the password and turn on MFA", "Write down what happened")),
        Map.of("code", "malware", "name", "Malicious software", "description", "A computer ran something it should not have.", "steps", List.of("Take the computer off the network", "Keep the evidence", "Search for the same file elsewhere", "Rebuild the computer", "Change passwords used on it")),
        Map.of("code", "general", "name", "General", "description", "For anything without a plan of its own.", "steps", List.of("Find out what is affected", "Stop it from getting worse", "Remove the cause", "Return to normal", "Write down what you learned")));

    private final Db db;
    private final AlertService alerts;
    private final AuthService auth;
    private final Audit audit;
    private final Notifier notifier;
    private final Files files;

    IncidentService(Db db, AlertService alerts, AuthService auth, Audit audit, Notifier notifier, Files files) { this.db = db; this.alerts = alerts; this.auth = auth; this.audit = audit; this.notifier = notifier; this.files = files; }

    @Transactional(readOnly = true)
    public Map<String, Object> list(String q, String severity, String status, Integer limit, String cursor) {
        return db.page(VIEW + " WHERE (i.title ILIKE :q OR i.summary ILIKE :q OR 'INC-' || i.number ILIKE :q) AND (cardinality(cast(:severity AS text[])) = 0 OR i.severity = ANY (cast(:severity AS text[])))"
            + ("all".equals(status) ? "" : status == null || status.isEmpty() ? " AND i.status IN " + OPEN : " AND i.status = ANY (cast(:status AS text[]))"), "number DESC", limit, cursor, "q", Db.like(q), "severity", Db.set(severity), "status", Db.set(status));
    }

    @Transactional(readOnly = true)
    public List<Row> recent(int n) { return db.list(VIEW + " ORDER BY i.number DESC LIMIT :n", "n", n); }

    @Transactional(readOnly = true)
    public List<Row> open() { return db.list(VIEW + " WHERE i.status IN " + OPEN + " ORDER BY " + Sql.rank("i.severity") + ", i.number DESC"); }

    @Transactional(readOnly = true)
    public Row detail(UUID id) {
        var i = db.find(VIEW + " WHERE i.id = :id", "id", id).orElseThrow(() -> ApiException.missing("Incident"));
        i.put("alerts", alerts.of(id));
        i.put("timeline", db.list("SELECT t.id, t.occurred_at AS at, t.kind, (SELECT full_name FROM users WHERE id = t.actor_id) AS actor, t.body FROM incident_timeline t WHERE t.incident_id = :id ORDER BY t.id DESC", "id", id));
        i.put("evidence", db.list("SELECT e.id, e.filename, e.size_bytes, e.sha256, e.description, coalesce((SELECT full_name FROM users WHERE id = e.added_by), 'a former member') AS added_by, e.added_at FROM incident_evidence e WHERE e.incident_id = :id ORDER BY e.added_at DESC", "id", id));
        i.put("actions", db.list("""
            SELECT a.id, a.action_type, a.title, a.target, a.impact, CASE WHEN a.status = 'proposed' AND a.expires_at < now() THEN 'expired' ELSE a.status END AS status, coalesce((SELECT full_name FROM users WHERE id = a.proposed_by), 'AEGIS ONE') AS proposed_by, a.proposed_at,
                   (SELECT full_name FROM users WHERE id = a.decided_by) AS decided_by, a.decided_at, a.expires_at, a.result ->> 'text' AS result FROM response_actions a WHERE a.incident_id = :id ORDER BY a.proposed_at DESC""", "id", id));
        var code = db.value(String.class, "SELECT coalesce(playbook_code, 'general') FROM incidents WHERE id = :id", "id", id);
        var plan = new LinkedHashMap<>(PLAYBOOKS.stream().filter(p -> p.get("code").equals(code)).findFirst().orElse(PLAYBOOKS.getLast()));
        plan.put("actions", possible(id));
        i.put("playbook", plan);
        return i;
    }

    /** What could be done about the addresses, accounts and systems that the alerts of this incident name. */
    private List<Map<String, String>> possible(UUID id) {
        var found = new ArrayList<Map<String, String>>();
        for (var key : db.values(String.class, "SELECT DISTINCT unnest(correlation_keys) AS k FROM alerts WHERE incident_id = :id ORDER BY k LIMIT 30", "id", id)) {
            var value = key.substring(key.indexOf(':') + 1);
            if (key.startsWith("ip:")) found.add(Map.of("type", "block_address", "title", "Block an address", "target", value, "impact", "Your firewall refuses all traffic from " + value + "."));
            if (key.startsWith("user:")) found.add(Map.of("type", "disable_user", "title", "Disable an account", "target", value, "impact", value + " is signed out everywhere. Whatever depends on this account stops."));
            if (key.startsWith("host:")) found.add(Map.of("type", "isolate_host", "title", "Isolate a system", "target", value, "impact", value + " loses its network connection. Its services stop for everyone."));
        }
        return found;
    }

    private Row lock(UUID id) { return db.find("SELECT * FROM incidents WHERE id = :id FOR UPDATE", "id", id).orElseThrow(() -> ApiException.missing("Incident")); }
    private static String ref(Row i) { return "INC-" + i.get("number"); }

    private void note(UUID incident, String kind, String body) {
        db.change("INSERT INTO incident_timeline (organization_id, incident_id, kind, body, actor_id) VALUES (app.current_org(), :i, :k, :b, app.current_user_id())", "i", incident, "k", kind, "b", body);
        db.change("UPDATE incidents SET updated_at = now() WHERE id = :i", "i", incident);
        notifier.changed();
    }

    private Row insert(String title, String summary, String severity, String origin, String playbook) {
        db.one("SELECT 1 AS ok FROM pg_advisory_xact_lock(hashtextextended('incident:' || app.current_org(), 0))"); // numbers without gaps or doubles
        return db.one("""
            INSERT INTO incidents (organization_id, number, title, summary, severity, origin, playbook_code, created_by)
            VALUES (app.current_org(), (SELECT coalesce(max(number), 0) + 1 FROM incidents WHERE organization_id = app.current_org()), :t, :s, :v, :o, :p, app.current_user_id()) RETURNING id, number, title""", "t", title.length() > 200 ? title.substring(0, 199) + "…" : title, "s", summary, "v", severity, "o", origin, "p", playbook);
    }

    public Row create(String title, String summary, String severity, String playbook, UUID alert) {
        if (playbook != null && !playbook.isEmpty() && PLAYBOOKS.stream().noneMatch(p -> p.get("code").equals(playbook))) throw ApiException.invalid("Unknown plan.");
        var i = insert(title.strip(), summary == null ? "" : summary.strip(), severity, "manual", playbook == null || playbook.isEmpty() ? null : playbook);
        note(i.id("id"), "created", "Opened by hand.");
        if (alert != null) {
            var a = db.find("SELECT title, incident_id FROM alerts WHERE id = :a FOR UPDATE", "a", alert).orElseThrow(() -> ApiException.missing("Alert"));
            if (a.get("incident_id") != null) throw ApiException.conflict("This alert already belongs to an incident.");
            link(i.id("id"), alert, a.text("title"));
        }
        audit.log("incident.created", ref(i));
        if (severity.equals("critical")) notifier.tell("incident", "Critical incident: " + title, "/incidents/" + i.id("id"), "incidents:write", true);
        return detail(i.id("id"));
    }

    private void link(UUID incident, UUID alert, String title) {
        db.change("UPDATE alerts SET incident_id = :i, status = CASE WHEN status = 'open' AND app.current_user_id() IS NOT NULL THEN 'acknowledged' ELSE status END WHERE id = :a", "i", incident, "a", alert);
        note(incident, "alert", "Linked: " + title);
    }

    /** Groups related alerts. An incident opens by itself once three different rules point at the same address, account or system. */
    @EventListener
    public void correlate(AlertService.Raised event) {
        var a = db.one("SELECT * FROM alerts WHERE id = :id", "id", event.alert());
        if (a.get("incident_id") != null || !List.of("critical", "high", "medium").contains(a.text("severity"))) return; // small alerts share accounts and systems by chance
        var related = db.list("""
            SELECT id, title, rule_code, origin, severity, incident_id, correlation_keys FROM alerts WHERE correlation_keys && cast(:k AS text[]) AND status IN ('open', 'acknowledged') AND severity IN ('critical', 'high', 'medium') AND certainty = 'confirmed'
            AND last_seen_at >= :first - interval '2 hours' AND first_seen_at <= :last + interval '2 hours' ORDER BY first_seen_at FOR UPDATE""", "k", ((List<?>) a.get("correlation_keys")).toArray(String[]::new), "first", a.get("first_seen_at"), "last", a.get("last_seen_at"));
        var open = related.stream().filter(r -> r.get("incident_id") != null).map(r -> r.id("incident_id")).map(id -> db.find("SELECT * FROM incidents WHERE id = :id AND status IN " + OPEN, "id", id).orElse(null)).filter(java.util.Objects::nonNull).findFirst();
        UUID id;
        if (open.isPresent()) id = open.get().id("id");
        else {
            if (related.stream().map(r -> r.text("rule_code") + r.text("origin")).distinct().count() < RULES_FOR_AN_INCIDENT) return;
            // Named after what most of the alerts have in common.
            var counts = new LinkedHashMap<String, Integer>();
            for (var r : related) for (var k : (List<?>) r.get("correlation_keys")) counts.merge((String) k, 1, Integer::sum);
            var key = counts.entrySet().stream().max(Map.Entry.<String, Integer>comparingByValue().thenComparing(e -> e.getKey().startsWith("host:") ? 1 : 0)).orElseThrow().getKey();
            var severity = related.stream().map(r -> r.text("severity")).min(java.util.Comparator.comparingInt(List.of("critical", "high", "medium")::indexOf)).orElseThrow();
            boolean account = related.stream().anyMatch(r -> List.of("AUTH-004", "AUTH-005").contains(String.valueOf(r.text("rule_code"))));
            var i = insert("Related activity on " + key.substring(key.indexOf(':') + 1), "Several detection rules point at the same place within two hours: " + String.join("; ", related.stream().map(r -> r.text("title")).toList()) + ".", severity, "correlation", account ? "account-takeover" : "malware");
            id = i.id("id");
            note(id, "created", "Opened automatically: three or more detection rules agree.");
            audit.log("incident.created", ref(i));
            notifier.tell("incident", (severity.equals("critical") ? "Critical incident: " : "New incident: ") + i.text("title"), "/incidents/" + id, "incidents:write", severity.equals("critical"));
        }
        for (var r : related) if (r.get("incident_id") == null) {
            link(id, r.id("id"), r.text("title"));
            db.change("UPDATE incidents SET severity = :s WHERE id = :id AND " + Sql.rank(":s") + " < " + Sql.rank("severity"), "id", id, "s", r.text("severity"));
        }
    }

    public Row severity(UUID id, String severity) {
        var i = lock(id);
        db.change("UPDATE incidents SET severity = :s WHERE id = :id", "id", id, "s", severity);
        note(id, "status", "Severity set to " + severity + ".");
        audit.log("incident.severity_changed", ref(i), Map.of("to", severity));
        return detail(id);
    }

    public Row assign(UUID id, UUID person) {
        var i = lock(id);
        db.change("UPDATE incidents SET assignee_id = :p WHERE id = :id", "id", id, "p", person);
        var name = person == null ? null : db.value(String.class, "SELECT full_name FROM users WHERE id = :p", "p", person);
        note(id, "assignment", name == null ? "Nobody is assigned now." : "Assigned to " + name + ".");
        if (person != null && !person.equals(Caller.current().userId())) db.change("INSERT INTO notifications (organization_id, user_id, kind, title, link) VALUES (app.current_org(), :p, 'assignment', :t, :l)", "p", person, "t", "You are responsible for " + ref(i), "l", "/incidents/" + id);
        audit.log("incident.assigned", ref(i));
        return detail(id);
    }

    public Row status(UUID id, String status, String resolution) {
        var i = lock(id);
        boolean done = List.of("resolved", "closed").contains(status);
        var text = resolution != null && !resolution.isBlank() ? resolution.strip() : i.text("resolution");
        if (done && text == null) throw ApiException.invalid("Say what solved it.");
        db.change("UPDATE incidents SET status = :s, resolution = :r, resolved_at = CASE WHEN :d THEN coalesce(resolved_at, now()) END WHERE id = :id", "id", id, "s", status, "r", done ? text : null, "d", done);
        if (done) db.change("UPDATE alerts SET status = 'resolved', closed_at = now(), closed_reason = :r WHERE incident_id = :id AND status IN ('open', 'acknowledged')", "id", id, "r", "Resolved with " + ref(i) + ".");
        note(id, "status", "Status set to " + status + "." + (status.equals("resolved") ? " " + text : ""));
        audit.log("incident.status_changed", ref(i), Map.of("to", status));
        return detail(id);
    }

    public Row addNote(UUID id, String body) {
        var i = lock(id);
        note(id, "note", body.strip());
        audit.log("incident.note_added", ref(i));
        return detail(id);
    }

    // --- Evidence ---

    public Row addEvidence(UUID id, String filename, byte[] data, String description) {
        var i = lock(id);
        var name = Files.name(filename);
        var f = files.save(data);
        db.change("INSERT INTO incident_evidence (organization_id, incident_id, filename, media_type, size_bytes, sha256, storage_key, description, added_by) VALUES (app.current_org(), :i, :f, 'application/octet-stream', :n, :h, :k, :d, app.current_user_id())",
            "i", id, "f", name, "n", data.length, "h", f.sha256(), "k", f.key(), "d", description == null ? "" : description);
        note(id, "evidence", "Added " + name + ".");
        audit.log("incident.evidence_added", ref(i), Map.of("file", name, "sha256", f.sha256()));
        return detail(id);
    }

    public record Download(String filename, byte[] data) {}

    public Download evidence(UUID id) {
        var e = db.find("SELECT filename, sha256, storage_key FROM incident_evidence WHERE id = :id", "id", id).orElseThrow(() -> ApiException.missing("File"));
        var data = files.load(e.text("storage_key"), e.text("sha256"));
        if (data == null) { audit.denied("evidence.changed_on_disk"); throw ApiException.conflict("This file was changed after it was added, so it is not handed out."); }
        audit.log("incident.evidence_downloaded", e.text("filename"));
        return new Download(e.text("filename"), data);
    }

    // --- Responses ---

    public Row propose(UUID id, String type, String target) {
        var i = lock(id);
        if (!List.of("open", "investigating", "contained").contains(i.text("status"))) throw ApiException.conflict("This incident is finished.");
        var p = possible(id).stream().filter(x -> x.get("type").equals(type) && x.get("target").equals(target)).findFirst().orElseThrow(() -> ApiException.invalid("This response does not fit the incident."));
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM response_actions WHERE incident_id = :i AND action_type = :t AND target = :g AND (status IN ('approved', 'running') OR status = 'proposed' AND expires_at > now()))", "i", id, "t", type, "g", target)) throw ApiException.conflict("This response is already waiting.");
        var parameters = db.json(Map.of("target", target));
        db.change("""
            INSERT INTO response_actions (organization_id, incident_id, action_type, title, target, parameters, parameters_hash, impact, proposed_by, expires_at)
            VALUES (app.current_org(), :i, :t, :n, :g, cast(:p AS jsonb), :h, :m, app.current_user_id(), :e)""", "i", id, "t", type, "n", p.get("title"), "g", target, "p", parameters, "h", Crypto.sha256(parameters), "m", p.get("impact"), "e", Instant.now().plus(Duration.ofDays(1)));
        note(id, "action", "Proposed: " + p.get("title").toLowerCase() + " (" + target + ").");
        audit.log("action.proposed", target, Map.of("type", type));
        notifier.tell("action", "Waiting for your decision: " + p.get("title").toLowerCase() + " (" + target + ")", "/incidents/" + id, "actions:approve", false);
        return detail(id);
    }

    private Row action(UUID id) { return db.find("SELECT * FROM response_actions WHERE id = :id FOR UPDATE", "id", id).orElseThrow(() -> ApiException.missing("Response")); }

    public Row decide(UUID id, boolean approve, String code) {
        var a = action(id);
        if (!a.text("status").equals("proposed")) throw ApiException.conflict("Someone has already decided this.");
        if (!((Instant) a.get("expires_at")).isAfter(Instant.now())) throw ApiException.conflict("This proposal has expired. Propose it again.");
        if (approve) {
            if (code == null || !code.matches("\\d{6}")) throw ApiException.invalid("Enter the 6 digits from your authenticator app.");
            if (!auth.checkCode(Caller.current().userId(), code)) throw ApiException.invalid("This code is not right. Two-step sign-in must be on to approve.");
        }
        db.change("UPDATE response_actions SET status = :s, decided_by = app.current_user_id(), decided_at = now() WHERE id = :id", "id", id, "s", approve ? "approved" : "rejected");
        note(a.id("incident_id"), "action", (approve ? "Approved: " : "Rejected: ") + a.text("title").toLowerCase() + " (" + a.text("target") + ").");
        audit.log(approve ? "action.approved" : "action.rejected", a.text("target"), Map.of("type", a.text("action_type")));
        return detail(a.id("incident_id"));
    }

    /** AEGIS ONE has no write access to customer systems, so a person carries out an approved action and confirms it here. */
    public Row complete(UUID id, String result) {
        var a = action(id);
        if (!a.text("status").equals("approved")) throw ApiException.conflict("Only an approved response can be marked as done.");
        db.change("UPDATE response_actions SET status = 'running' WHERE id = :id", "id", id);
        db.change("UPDATE response_actions SET status = 'succeeded', finished_at = now(), result = jsonb_build_object('text', cast(:r AS text)) WHERE id = :id", "id", id, "r", "Done by " + Caller.current().name() + (result == null || result.isBlank() ? "." : ": " + result.strip()));
        note(a.id("incident_id"), "action", "Done: " + a.text("title").toLowerCase() + " (" + a.text("target") + ").");
        audit.log("action.completed", a.text("target"), Map.of("type", a.text("action_type")));
        return detail(a.id("incident_id"));
    }
}
