package com.aegisone.reports;

import com.aegisone.audit.Audit;
import com.aegisone.compliance.ComplianceService;
import com.aegisone.dashboard.DashboardService;
import com.aegisone.incidents.IncidentService;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Words;
import com.aegisone.vulnerabilities.VulnerabilityService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.aegisone.platform.Words.human;
import static com.aegisone.platform.Words.name;

/** A report is a snapshot: its content is kept as it was on the day it was made. The browser turns it into a PDF. */
@Service
@Transactional
public class ReportService {
    /** What somebody must be allowed to read before a report may show it. */
    private static final Map<String, String> NEEDS = Map.of("executive", "dashboard:read", "vulnerability", "vulns:read", "incident", "incidents:read", "cloud", "cloud:read", "compliance", "compliance:read");
    private final Db db;
    private final Audit audit;
    private final VulnerabilityService vulnerabilities;
    private final IncidentService incidents;
    private final DashboardService dashboard;
    private final ComplianceService compliance;

    ReportService(Db db, Audit audit, VulnerabilityService vulnerabilities, IncidentService incidents, DashboardService dashboard, ComplianceService compliance) { this.db = db; this.audit = audit; this.vulnerabilities = vulnerabilities; this.incidents = incidents; this.dashboard = dashboard; this.compliance = compliance; }

    private static final String VIEW = "SELECT r.id, r.kind, r.title, r.status, coalesce((SELECT full_name FROM users WHERE id = r.requested_by), 'a former member') AS requested_by, r.created_at FROM reports r";

    @Transactional(readOnly = true)
    public Map<String, Object> list(Integer limit, String cursor) { return db.page(VIEW, "created_at DESC", limit, cursor); }

    @Transactional(readOnly = true)
    public Object content(UUID id) {
        var r = db.find("SELECT kind, body FROM reports WHERE id = :id", "id", id).orElseThrow(() -> ApiException.missing("Report"));
        if (!Caller.current().can(NEEDS.get(r.text("kind")))) throw ApiException.missing("Report");
        return r.get("body");
    }

    public Row create(String kind, UUID incident) {
        if (!Caller.current().can(NEEDS.get(kind))) throw ApiException.invalid("Your role cannot read what this report shows.");
        var body = new LinkedHashMap<String, Object>();
        var sections = switch (kind) {
            case "vulnerability" -> vulnerability();
            case "incident" -> incident(incident);
            case "cloud" -> cloud();
            case "compliance" -> compliance();
            default -> executive();
        };
        var title = Map.of("executive", "Executive summary", "vulnerability", "Vulnerability report", "incident", "Incident report", "cloud", "Cloud security report", "compliance", "Compliance report").get(kind);
        body.put("title", title);
        body.put("subtitle", db.value(String.class, "SELECT name || CASE WHEN is_demo THEN '. Sample data' ELSE '' END FROM organizations WHERE id = app.current_org()") + ". " + Words.time(Instant.now()));
        body.put("sections", sections);
        var id = db.one("INSERT INTO reports (organization_id, kind, title, status, body, requested_by, finished_at) VALUES (app.current_org(), :k, :t, 'ready', cast(:b AS jsonb), app.current_user_id(), now()) RETURNING id", "k", kind, "t", title, "b", body).id("id");
        audit.log("report.created", title);
        return db.one(VIEW + " WHERE r.id = :id", "id", id);
    }

    private static Map<String, Object> table(List<String> head, List<List<String>> rows) { return Map.of("head", head, "rows", rows); }
    private static Map<String, Object> section(String heading, List<String> paragraphs, Map<String, Object> table) {
        var s = new LinkedHashMap<String, Object>();
        s.put("heading", heading);
        if (!paragraphs.isEmpty()) s.put("paragraphs", paragraphs);
        if (table != null) s.put("table", table);
        return s;
    }

    private Map<String, Object> findings(List<Row> open) {
        return table(List.of("Priority", "Vulnerability", "System", "Due"), open.stream().map(f -> {
            var p = (Map<?, ?>) f.get("priority");
            return List.of(p.get("score") + " " + human((String) p.get("band")), f.text("title").equals(f.text("cve_id")) ? f.text("cve_id") : f.text("title") + " (" + f.text("cve_id") + ")", (String) ((Map<?, ?>) f.get("asset")).get("name"), Words.day(f.get("due_on")) + (f.is("overdue") ? ", overdue" : ""));
        }).toList());
    }

    private List<Object> vulnerability() {
        var open = vulnerabilities.open(500);
        int total = ((Map<?, ?>) vulnerabilities.summary().get("by_band")).values().stream().mapToInt(x -> (Integer) x).sum();
        var fixes = new LinkedHashMap<String, String>();
        open.forEach(f -> fixes.putIfAbsent(f.text("cve_id"), f.text("fix")));
        return List.of(section(Words.plural(total, "open vulnerability", "open vulnerabilities"), total > open.size() ? List.of("Priority combines severity, known attacks, the importance of the system, whether it can be reached from the internet, and business impact.", "The table shows the " + open.size() + " most important ones.") : List.of("Priority combines severity, known attacks, the importance of the system, whether it can be reached from the internet, and business impact."), findings(open)),
            section("How to fix them", List.of(), table(List.of("Vulnerability", "Fix"), fixes.entrySet().stream().map(e -> List.of(e.getKey(), e.getValue())).toList())));
    }

    private List<Object> incident(UUID only) {
        var ids = only != null ? List.of(only) : db.values(UUID.class, "SELECT id FROM incidents WHERE created_at > now() - interval '30 days' OR status IN ('open', 'investigating', 'contained') ORDER BY number DESC LIMIT 25");
        var sections = new ArrayList<Object>();
        for (var id : ids) {
            var i = incidents.detail(id);
            var text = new ArrayList<>(List.of(human(i.text("severity")) + ", " + i.text("status") + ". Responsible: " + name(i.get("assignee"), "nobody") + "."));
            if (!i.text("summary").isEmpty()) text.add(i.text("summary"));
            if (i.text("resolution") != null) text.add("Solved: " + i.text("resolution"));
            var rows = new ArrayList<List<String>>();
            for (var t : (List<?>) i.get("timeline")) { var x = (Row) t; rows.add(List.of(Words.time(x.get("at")), x.text("actor") == null ? "AEGIS ONE" : x.text("actor"), x.text("body"))); }
            sections.add(section(Words.incident(i.number("number")) + ": " + i.text("title"), text, table(List.of("Time", "Who", "What"), rows.reversed())));
        }
        return sections.isEmpty() ? List.of(section("No incidents", List.of("There were no incidents in the last 30 days."), null)) : sections;
    }

    private List<Object> cloud() {
        var open = db.list("SELECT severity, resource, title, remediation FROM cloud_findings WHERE status = 'open' ORDER BY " + com.aegisone.platform.Sql.rank("severity") + ", resource LIMIT 500");
        boolean checked = db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM cloud_accounts WHERE last_assessed_at IS NOT NULL)");
        return List.of(section(checked ? Words.plural(open.size(), "open problem") + " in AWS" : "No AWS account was checked", List.of("Read-only checks. Nothing in the account was changed."), checked ? table(List.of("Severity", "Resource", "Problem", "Fix"), open.stream().map(f -> List.of(human(f.text("severity")), f.text("resource"), f.text("title"), f.text("remediation"))).toList()) : null));
    }

    private List<Object> compliance() {
        var sections = new ArrayList<Object>();
        sections.add(section("What this is", List.of("An overview to help you prepare. It is not a certificate and not an audit opinion. \"Automatic\" means AEGIS ONE checked it; \"person\" means someone in your organization confirmed it."), null));
        for (var f : compliance.frameworks()) if (f.is("available")) sections.add(section(f.text("name"), List.of(), table(List.of("Control", "Summary", "Status", "Checked by"),
            compliance.controls(f.text("code"), null).stream().map(c -> List.of(c.text("reference"), c.text("summary"), human(c.text("status")), Map.of("automated", "Automatic", "human", "Person", "both", "Both").get(c.text("verification")))).toList())));
        return sections;
    }

    private List<Object> executive() {
        var s = dashboard.score();
        var factors = (Map<?, ?>) s.get("factors");
        var rows = new ArrayList<List<String>>();
        for (var e : factors.entrySet()) rows.add(List.of(human((String) e.getKey()), e.getValue() == null ? "Not measured" : String.valueOf(Math.round((Double) e.getValue())), (String) ((Map<?, ?>) s.get("explain")).get(e.getKey())));
        return List.of(section(s.get("score") == null ? "Not enough data for a score" : "Security score: " + s.get("score") + " of 100, " + s.get("band"), List.of("Based on " + s.get("coverage") + "% of the full picture." + (Boolean.TRUE.equals(s.get("capped")) ? " The score is held at 59 while a critical incident is open." : "")), table(List.of("Area", "Score", "Why"), rows)),
            section("Open incidents", List.of(), table(List.of("Incident", "Severity", "Status", "Responsible"), incidents.open().stream().map(i -> List.of(Words.incident(i.number("number")) + " " + i.text("title"), human(i.text("severity")), human(i.text("status")), name(i.get("assignee"), "Nobody"))).toList())),
            section("Fix these first", List.of(), findings(vulnerabilities.open(5))));
    }
}
