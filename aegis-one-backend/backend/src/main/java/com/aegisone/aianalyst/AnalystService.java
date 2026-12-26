package com.aegisone.aianalyst;

import com.aegisone.attackgraph.GraphService;
import com.aegisone.audit.Audit;
import com.aegisone.compliance.ComplianceService;
import com.aegisone.incidents.IncidentService;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Settings;
import com.aegisone.platform.Sql;
import com.aegisone.platform.Words;
import com.aegisone.vulnerabilities.VulnerabilityService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/** Collects the records that the asker may read, sends them with the question to the analyst service, and checks the answer once more. */
@Service
public class AnalystService {
    static final int DAILY = 200;
    private static final Logger log = LoggerFactory.getLogger(AnalystService.class);

    /** One stored fact. The most important ones of each type come first. */
    record Fact(String type, String id, String label, String link, boolean confirmed, String text, String fix, List<String> names) {}

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).version(HttpClient.Version.HTTP_1_1).build();
    private final Db db;
    private final Jobs jobs;
    private final Settings settings;
    private final Audit audit;
    private final VulnerabilityService vulnerabilities;
    private final IncidentService incidents;
    private final GraphService graph;
    private final ComplianceService compliance;

    AnalystService(Db db, Jobs jobs, Settings settings, Audit audit, VulnerabilityService vulnerabilities, IncidentService incidents, GraphService graph, ComplianceService compliance) {
        this.db = db; this.jobs = jobs; this.settings = settings; this.audit = audit; this.vulnerabilities = vulnerabilities; this.incidents = incidents; this.graph = graph; this.compliance = compliance;
    }

    private static List<String> names(Object... values) { return java.util.Arrays.stream(values).filter(Objects::nonNull).map(String::valueOf).filter(s -> s.length() > 1).distinct().toList(); }

    @Transactional(readOnly = true)
    List<Fact> facts() {
        var me = Caller.current();
        var facts = new ArrayList<Fact>();
        if (me.can("incidents:read")) for (var i : incidents.open()) {
            var waiting = db.list("SELECT title, target FROM response_actions WHERE incident_id = :i AND status = 'proposed' AND expires_at > now()", "i", i.id("id"));
            facts.add(new Fact("Incident", i.text("id"), Words.incident(i.number("number")), "/incidents/" + i.id("id"), true, Words.incident(i.number("number")) + ", " + i.text("severity") + ", " + i.text("status") + ", opened " + Words.time(i.get("created_at")) + ": " + i.text("title") + ". " + i.text("summary") + (i.get("assignee") == null ? " Nobody is responsible for it yet." : ""),
                waiting.isEmpty() ? "" : "Decide on the proposed response for " + Words.incident(i.number("number")) + ": " + waiting.getFirst().text("title").toLowerCase() + " (" + waiting.getFirst().text("target") + ").", names(Words.name(i.get("assignee"), null), waiting.isEmpty() ? null : waiting.getFirst().text("target"))));
        }
        if (me.can("vulns:read")) for (var f : vulnerabilities.open(100)) {
            var asset = (Map<?, ?>) f.get("asset");
            facts.add(new Fact("Vulnerability", f.text("id"), f.text("cve_id") + " on " + asset.get("name"), "/vulnerabilities/" + f.id("id"), true, f.text("title") + " (" + f.text("cve_id") + ") on " + asset.get("name") + ": " + f.text("matched_on") + ". Priority " + f.number("priority_score") + " of 100."
                + (f.is("known_exploited") ? " Attackers are known to use it." : "") + (Boolean.TRUE.equals(asset.get("internet_exposed")) ? " The system can be reached from the internet." : "") + " Due " + Words.day(f.get("due_on")) + (f.is("overdue") ? ", which has passed." : "."), f.text("fix"), names(asset.get("name"))));
        }
        if (me.can("alerts:read")) for (var a : db.list("SELECT id, title, explanation, certainty, severity, entity, last_seen_at, next_steps, status, rule_code, (SELECT name FROM assets WHERE id = asset_id) AS asset FROM alerts WHERE last_seen_at > now() - interval '30 days' ORDER BY status IN ('open', 'acknowledged') DESC, " + Sql.rank("severity") + ", last_seen_at DESC LIMIT 100"))
            facts.add(new Fact("Alert", a.text("id"), a.text("title"), "/threats/" + a.id("id"), a.text("certainty").equals("confirmed"), Words.time(a.get("last_seen_at")) + ", " + a.text("severity") + ", " + a.text("status").replace('_', ' ') + ": " + a.text("title") + ". " + a.text("explanation"), String.join(" ", ((List<?>) a.get("next_steps")).stream().map(String::valueOf).toList()),
                names(a.text("entity").replaceFirst("^\\w+:", "").replaceFirst("[|].*", ""), a.text("asset"))));
        if (me.can("assets:read")) for (var a : db.list("SELECT id, name, kind, internet_exposed, risk, status, open_findings, environment, (SELECT string_agg(c ->> 'title', '; ') FROM jsonb_array_elements(checks) c WHERE NOT (c ->> 'passed')::boolean) AS failed FROM asset_overview ORDER BY risk DESC, name LIMIT 100"))
            facts.add(new Fact("System", a.text("id"), a.text("name"), "/attack-surface/" + a.id("id"), true, a.text("name") + " is a " + a.text("kind").replace('_', ' ') + " (" + a.text("environment") + "). " + (a.get("internet_exposed") == null ? "It is not known whether it can be reached from the internet." : a.is("internet_exposed") ? "It can be reached from the internet." : "It cannot be reached from the internet.")
                + " Risk " + a.number("risk") + " of 100, " + Words.plural(a.number("open_findings"), "open vulnerability", "open vulnerabilities") + "." + (a.text("failed") == null ? "" : " Checks not met: " + a.text("failed") + "."), "", names(a.text("name"))));
        if (me.can("cloud:read")) for (var c : db.list("SELECT id, title, resource, severity, remediation FROM cloud_findings WHERE status = 'open' ORDER BY " + Sql.rank("severity") + ", first_seen_at LIMIT 100"))
            facts.add(new Fact("Cloud", c.text("id"), c.text("resource"), "/cloud", true, "AWS, " + c.text("severity") + ", " + c.text("resource") + ": " + c.text("title"), c.text("remediation"), names(c.text("resource"))));
        if (me.can("graph:read")) {
            var report = graph.paths(java.util.Set.of());
            for (var p : report.items().stream().limit(20).toList())
                facts.add(new Fact("Attack path", "path-" + com.aegisone.platform.Crypto.sha256(p.id()).substring(0, 16), p.name(), "/attack-paths", false, "A way from " + p.entry().label() + " to " + p.target().label() + " in " + Words.plural(p.steps().size(), "step") + ", risk " + p.riskScore() + " of 100. "
                    + String.join(" ", p.steps().stream().map(s -> s.from().label() + " to " + s.to().label() + ": " + s.edge().evidence()).toList()) + " It comes from collected settings. Nobody has tried it.", report.bestFix() == null ? "" : report.bestFix().fix(), names(p.steps().stream().flatMap(s -> java.util.stream.Stream.of(s.from().label(), s.to().label())).filter(n -> !n.equals("Internet")).toArray())));
        }
        if (me.can("compliance:read")) for (var c : compliance.controls(null, "not_met"))
            facts.add(new Fact("Control", c.text("id"), c.text("framework") + " " + c.text("reference"), "/compliance", true, c.text("framework") + " " + c.text("reference") + " is not met: " + c.text("summary") + (c.text("automated_detail") == null ? "" : " " + c.text("automated_detail")), "", List.of()));
        return facts.size() > 480 ? facts.subList(0, 480) : facts;
    }

    private JsonNode send(String path, Object body) {
        try {
            var r = HttpRequest.newBuilder(URI.create(settings.analystUrl() + path)).timeout(Duration.ofSeconds(100)).header("Authorization", "Bearer " + settings.internalToken()).header("Content-Type", "application/json");
            var answer = http.send((body == null ? r.GET() : r.POST(HttpRequest.BodyPublishers.ofString(db.json(body)))).build(), HttpResponse.BodyHandlers.ofString());
            if (answer.statusCode() == 200) return db.mapper().readTree(answer.body());
            log.warn("the analyst service answered {}", answer.statusCode());
            if (answer.statusCode() == 403) throw ApiException.conflict("An outside AI provider is set up. The owner has to agree first, under Settings, before questions are sent to it.");
        } catch (IOException | tools.jackson.core.JacksonException e) { log.warn("the analyst service could not be reached: {}", e.getMessage()); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        throw new ApiException(503, "analyst_unavailable", "The analyst cannot answer right now. Nothing is lost: try again in a moment.");
    }

    /** The question and the answer are stored together, so a failed question leaves nothing half done. */
    public Map<String, Object> ask(UUID conversation, String question) {
        var me = Caller.current();
        if (jobs.transaction(this::today) >= DAILY) throw ApiException.busy("Your organization has reached today's limit of " + DAILY + " questions.");
        if (conversation != null) jobs.transaction(() -> owned(conversation));
        var facts = jobs.transaction(this::facts);
        boolean consent = jobs.transaction(this::consent);
        var answer = send("/v1/answer", Map.of("question", question.strip(), "external_consent", consent, "records", facts.stream().map(f -> Map.of("id", f.id(), "type", f.type(), "certainty", f.confirmed() ? "confirmed" : "potential", "text", cut(f.text(), 3900), "fix", cut(f.fix() == null ? "" : f.fix(), 1900), "names", f.names())).toList()));
        var known = new LinkedHashMap<String, Fact>();
        facts.forEach(f -> known.put(f.id(), f));
        var statements = check(answer.path("statements"), known);
        return jobs.transaction(() -> {
            var id = conversation != null ? conversation : db.one("INSERT INTO ai_conversations (organization_id, user_id, title) VALUES (app.current_org(), app.current_user_id(), :t) RETURNING id", "t", cut(question.strip(), 80)).id("id");
            db.change("INSERT INTO ai_messages (organization_id, conversation_id, author, content, created_at) VALUES (app.current_org(), :c, 'person', jsonb_build_object('text', cast(:q AS text)), clock_timestamp())", "c", id, "q", question.strip());
            db.change("INSERT INTO ai_messages (organization_id, conversation_id, author, content, provider, model, input_tokens, output_tokens, created_at) VALUES (app.current_org(), :c, 'analyst', cast(:s AS jsonb), :p, :m, :i, :o, clock_timestamp())",
                "c", id, "s", db.json(statements), "p", answer.path("provider").asString("offline"), "m", answer.path("model").asString(null), "i", answer.path("input_tokens").asInt(0), "o", answer.path("output_tokens").asInt(0));
            db.change("UPDATE ai_conversations SET updated_at = now(), questions = questions + 1 WHERE id = :c", "c", id);
            audit.log("analyst.asked", null, Map.of("provider", answer.path("provider").asString("offline"), "sent_outside", String.valueOf(answer.path("sent_externally").asBoolean(false)), "by", me.role()));
            return view(id);
        });
    }

    /** The last word is here, whatever the model said: no real record, no finding. */
    static List<Map<String, Object>> check(JsonNode statements, Map<String, Fact> known) {
        var kept = new ArrayList<Map<String, Object>>();
        for (var s : statements) {
            var kind = s.path("kind").asString("");
            var sources = new ArrayList<Fact>();
            for (var id : s.path("sources")) if (known.containsKey(id.asString()) && !sources.contains(known.get(id.asString()))) sources.add(known.get(id.asString()));
            if (!List.of("confirmed_finding", "potential_risk", "inference", "recommendation", "not_available").contains(kind) || sources.isEmpty() && !kind.equals("not_available")) continue;
            if (kind.equals("confirmed_finding") && sources.stream().noneMatch(Fact::confirmed)) kind = "potential_risk";
            kept.add(Map.of("kind", kind, "text", s.path("text").asString(""), "sources", sources.stream().map(f -> Map.of("type", f.type(), "id", f.id(), "label", f.label(), "link", f.link())).toList()));
        }
        return kept.isEmpty() ? List.of(Map.of("kind", "not_available", "text", "Your organization's records do not say.", "sources", List.of())) : kept;
    }

    private static String cut(String s, int n) { return s.length() <= n ? s : s.substring(0, n - 1) + "…"; }

    // --- Conversations: private to the person who asked ---

    private Row owned(UUID id) { return db.find("SELECT id, title, updated_at FROM ai_conversations WHERE id = :id AND user_id = app.current_user_id()", "id", id).orElseThrow(() -> ApiException.missing("Conversation")); }

    private Row view(UUID id) {
        return owned(id).with("messages", db.list("SELECT id, author, CASE WHEN author = 'person' THEN content ->> 'text' END AS text, CASE WHEN author = 'analyst' THEN content ELSE '[]'::jsonb END AS statements, CASE provider WHEN 'offline' THEN 'Offline analyst' ELSE initcap(provider) || coalesce(' ' || model, '') END AS provider, created_at FROM ai_messages WHERE conversation_id = :id ORDER BY created_at, author DESC", "id", id));
    }

    @Transactional(readOnly = true)
    public List<Row> conversations() { return db.values(UUID.class, "SELECT id FROM ai_conversations WHERE user_id = app.current_user_id() ORDER BY updated_at DESC LIMIT 30").stream().map(this::view).toList(); }

    @Transactional
    public void delete(UUID id) { owned(id); db.change("DELETE FROM ai_conversations WHERE id = :id", "id", id); }

    private int today() { return db.value(Integer.class, "SELECT count(*)::int FROM ai_messages WHERE author = 'person' AND created_at > date_trunc('day', now())"); }
    private boolean consent() { return db.value(Boolean.class, "SELECT coalesce((settings ->> 'ai_outside')::boolean, false) FROM organizations WHERE id = app.current_org()"); }

    public Map<String, Object> usage() {
        JsonNode service = null;
        try { service = send("/v1/provider", null); } catch (ApiException e) { log.info("provider unknown: {}", e.getMessage()); }
        var name = service == null ? "Not reachable" : service.path("provider").asString();
        var u = new LinkedHashMap<String, Object>();
        u.put("provider", name.equals("offline") ? "Offline analyst" : service == null ? name : Words.human(name) + " " + service.path("model").asString(""));
        u.put("external", service != null && service.path("external").asBoolean(false));
        jobs.transaction(() -> {
            u.put("consent", consent());
            u.put("questions_today", today());
            u.put("daily_limit", DAILY);
            return u.put("tokens_month", db.value(Integer.class, "SELECT coalesce(sum(coalesce(input_tokens, 0) + coalesce(output_tokens, 0)), 0)::int FROM ai_messages WHERE created_at > date_trunc('month', now())"));
        });
        return u;
    }

    @Transactional
    public void setConsent(boolean allowed) {
        db.change("UPDATE organizations SET settings = settings || jsonb_build_object('ai_outside', cast(:a AS boolean)) WHERE id = app.current_org()", "a", allowed);
        audit.log(allowed ? "analyst.outside_allowed" : "analyst.outside_forbidden", null);
    }
}
