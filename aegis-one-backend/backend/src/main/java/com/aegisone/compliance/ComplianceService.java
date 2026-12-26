package com.aegisone.compliance;

import com.aegisone.audit.Audit;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Files;
import com.aegisone.platform.Words;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Prepares for an audit. It never says "compliant": that is for an auditor to decide. */
@Service
@Transactional
public class ComplianceService {
    /** pass is null when nothing was measured. */
    record Result(Boolean pass, String detail, String link) {}

    private final Db db;
    private final Audit audit;
    private final Files files;

    ComplianceService(Db db, Audit audit, Files files) { this.db = db; this.audit = audit; this.files = files; }

    private Map<String, Result> checks() {
        var f = db.one("""
            SELECT (SELECT count(*)::int FROM organization_members m JOIN users u ON u.id = m.user_id WHERE m.organization_id = app.current_org() AND m.status = 'active' AND NOT u.mfa_enabled) AS no_mfa,
              EXISTS (SELECT 1 FROM cloud_accounts WHERE status = 'connected') AS cloud, (SELECT count(*)::int FROM cloud_findings WHERE status = 'open' AND check_code = 'IAM_WILDCARD') AS wildcard, (SELECT count(*)::int FROM cloud_findings WHERE status = 'open' AND check_code LIKE 'CLOUDTRAIL%') AS trail,
              (SELECT count(*)::int FROM assets a, jsonb_array_elements(a.checks) c WHERE archived_at IS NULL AND c ->> 'code' = 'services') AS surface, (SELECT count(*)::int FROM assets a, jsonb_array_elements(a.checks) c WHERE archived_at IS NULL AND c ->> 'code' = 'services' AND NOT (c ->> 'passed')::boolean) AS surface_bad,
              (SELECT count(*)::int FROM assets a, jsonb_array_elements(a.checks) c WHERE archived_at IS NULL AND c ->> 'code' = 'tls_modern') AS tls, (SELECT count(*)::int FROM assets a, jsonb_array_elements(a.checks) c WHERE archived_at IS NULL AND c ->> 'code' = 'tls_modern' AND NOT (c ->> 'passed')::boolean) AS tls_bad,
              EXISTS (SELECT 1 FROM assets WHERE archived_at IS NULL AND software_checked_at IS NOT NULL) AS software, (SELECT count(*)::int FROM asset_vulnerabilities WHERE status IN ('open', 'in_progress') AND due_on < current_date) AS late,
              (SELECT count(*)::int FROM log_sources WHERE is_active) AS sources, (SELECT count(*)::int FROM log_sources s WHERE is_active AND NOT EXISTS (SELECT 1 FROM security_events e WHERE e.source_id = s.id AND e.occurred_at > now() - interval '1 day' AND e.received_at > now() - interval '1 hour')) AS silent,
              EXISTS (SELECT 1 FROM incidents) AS incidents, (SELECT count(*)::int FROM incidents WHERE status IN ('open', 'investigating', 'contained') AND assignee_id IS NULL) AS unassigned,
              (SELECT count(*)::int FROM assets WHERE archived_at IS NULL) AS assets, (SELECT count(*)::int FROM assets WHERE archived_at IS NULL AND owner_id IS NULL) AS unowned""");
        var r = new HashMap<String, Result>();
        r.put("mfa", new Result(f.number("no_mfa") == 0, f.number("no_mfa") == 0 ? "Every member uses two-step sign-in." : Words.plural(f.number("no_mfa"), "member") + " without two-step sign-in.", "/settings/members"));
        r.put("cloud_iam", new Result(f.is("cloud") ? f.number("wildcard") == 0 : null, "AWS roles compared with the rule \"no role may do everything\".", "/cloud"));
        r.put("trail", new Result(f.is("cloud") ? f.number("trail") == 0 : null, "AWS activity logging and its protection.", "/cloud"));
        r.put("surface", new Result(f.number("surface") > 0 ? f.number("surface_bad") == 0 : null, "Open ports on internet-facing systems, last scan.", "/attack-surface"));
        r.put("tls", new Result(f.number("tls") > 0 ? f.number("tls_bad") == 0 : null, "TLS versions accepted by internet-facing systems.", "/attack-surface"));
        r.put("vulns", new Result(f.is("software") ? f.number("late") == 0 : null, f.number("late") == 0 ? "Nothing is past its due date." : Words.plural(f.number("late"), "vulnerability", "vulnerabilities") + " past the due date.", "/vulnerabilities"));
        r.put("logs", new Result(f.number("sources") > 0 ? f.number("silent") == 0 : null, f.number("silent") == 0 ? "Every log source sent something in the last hour." : Words.plural(f.number("silent"), "log source") + " sent nothing in the last hour.", "/settings/sources"));
        r.put("incidents", new Result(f.is("incidents") ? f.number("unassigned") == 0 : null, f.number("unassigned") == 0 ? "Every open incident has someone responsible." : Words.plural(f.number("unassigned"), "open incident") + " without anyone responsible.", "/incidents"));
        r.put("owners", new Result(f.number("assets") > 0 ? f.number("unowned") == 0 : null, f.number("unowned") == 0 ? "Every system has an owner." : Words.plural(f.number("unowned"), "system") + " without an owner.", "/attack-surface"));
        return r;
    }

    @Transactional(readOnly = true)
    public List<Row> controls(String framework, String status) {
        var checks = checks();
        return db.list("""
            SELECT c.id, c.framework_code AS framework, c.reference, c.area, c.summary, c.verification, c.check_codes, a.human_result, (SELECT full_name FROM users WHERE id = a.reviewed_by) AS reviewed_by, a.reviewed_at, coalesce(a.note, '') AS note,
              coalesce((SELECT jsonb_agg(jsonb_build_object('id', e.id, 'title', e.title, 'origin', e.origin, 'collected_at', e.collected_at) ORDER BY e.collected_at) FROM compliance_evidence e WHERE e.assessment_id = a.id), '[]') AS evidence
            FROM compliance_controls c LEFT JOIN compliance_assessments a ON a.control_id = c.id AND a.organization_id = app.current_org()
            WHERE cardinality(cast(:f AS text[])) = 0 OR c.framework_code = ANY (cast(:f AS text[])) ORDER BY c.framework_code, string_to_array(regexp_replace(c.reference, '[^0-9.]', '', 'g'), '.')::int[]""", "f", Db.set(framework)).stream().map(c -> {
            var codes = (List<?>) c.remove("check_codes");
            var check = codes.isEmpty() ? null : checks.get((String) codes.getFirst());
            var auto = check == null ? null : check.pass() == null ? "no_data" : check.pass() ? "pass" : "fail";
            var human = c.text("human_result");
            // An automatic failure always counts. A pass alone is enough only where no person has to judge.
            var result = "not_applicable".equals(human) ? "not_applicable" : "fail".equals(auto) || "not_met".equals(human) ? "not_met" : c.text("verification").equals("automated") ? "pass".equals(auto) ? "met" : "to_review" : "met".equals(human) ? "met" : "to_review";
            return c.with("automated_result", auto).with("automated_detail", check == null ? null : check.detail()).with("fix_link", "fail".equals(auto) ? check.link() : null).with("status", result);
        }).filter(c -> status == null || status.isEmpty() || List.of(status.split(",")).contains(c.text("status"))).toList();
    }

    @Transactional(readOnly = true)
    public List<Row> frameworks() {
        var all = controls(null, null);
        return db.list("SELECT code, name, version, EXISTS (SELECT 1 FROM compliance_controls c WHERE c.framework_code = f.code) AS available, licence_note AS note FROM compliance_frameworks f ORDER BY code = 'CIS', code DESC").stream().map(f -> {
            for (var s : List.of("met", "not_met", "to_review", "not_applicable")) f.put(s, (int) all.stream().filter(c -> c.text("framework").equals(f.text("code")) && c.text("status").equals(s)).count());
            return f;
        }).toList();
    }

    private Row one(UUID control) { return controls(null, null).stream().filter(c -> c.id("id").equals(control)).findFirst().orElseThrow(() -> ApiException.missing("Control")); }

    private UUID assessment(UUID control) {
        return db.one("INSERT INTO compliance_assessments (organization_id, control_id) VALUES (app.current_org(), :c) ON CONFLICT (organization_id, control_id) DO UPDATE SET updated_at = now() RETURNING id", "c", control).id("id");
    }

    public Row review(UUID control, String result, String note) {
        var c = one(control);
        db.change("UPDATE compliance_assessments SET human_result = :r, note = :n, reviewed_by = app.current_user_id(), reviewed_at = now() WHERE id = :id", "id", assessment(control), "r", result, "n", note.strip());
        audit.log("compliance.reviewed", c.text("framework") + " " + c.text("reference"), Map.of("result", result));
        return one(control);
    }

    public Row addEvidence(UUID control, String filename, byte[] data) {
        var c = one(control);
        var name = Files.name(filename);
        var f = files.save(data);
        db.change("INSERT INTO compliance_evidence (organization_id, assessment_id, origin, title, storage_key, sha256, added_by) VALUES (app.current_org(), :a, 'uploaded', :t, :k, :h, app.current_user_id())", "a", assessment(control), "t", name, "k", f.key(), "h", f.sha256());
        audit.log("compliance.evidence_added", c.text("framework") + " " + c.text("reference"), Map.of("file", name, "sha256", f.sha256()));
        return one(control);
    }

    public record Download(String filename, byte[] data) {}

    public Download evidence(UUID id) {
        var e = db.find("SELECT title, sha256, storage_key FROM compliance_evidence WHERE id = :id AND origin = 'uploaded'", "id", id).orElseThrow(() -> ApiException.missing("File"));
        var data = files.load(e.text("storage_key"), e.text("sha256"));
        if (data == null) { audit.denied("evidence.changed_on_disk"); throw ApiException.conflict("This file was changed after it was added, so it is not handed out."); }
        audit.log("compliance.evidence_downloaded", e.text("title"));
        return new Download(e.text("title"), data);
    }
}
