package com.aegisone.cloudsecurity;

import com.aegisone.audit.Audit;
import com.aegisone.notifications.Notifier;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Redis;
import com.aegisone.platform.Settings;
import com.aegisone.platform.Sql;
import com.aegisone.vulnerabilities.Scoring;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** AWS accounts. Core never holds AWS credentials: it orders a read-only assessment from the cloud worker and stores the result. */
@Service
public class CloudService {
    private static final Logger log = LoggerFactory.getLogger(CloudService.class);
    static final String JOBS = "aegis:cloud:jobs", RESULTS = "aegis:cloud:results", GROUP = "core";
    private final Db db;
    private final Audit audit;
    private final Redis redis;
    private final Settings settings;
    private final Jobs jobs;
    private final Notifier notifier;

    CloudService(Db db, Audit audit, Redis redis, Settings settings, Jobs jobs, Notifier notifier) { this.db = db; this.audit = audit; this.redis = redis; this.settings = settings; this.jobs = jobs; this.notifier = notifier; }

    private static final String VIEW = "SELECT a.id, a.account_ref, a.display_name, a.role_arn, a.regions, a.status, a.last_error, a.last_assessed_at, a.external_id, a.checks, (SELECT count(*)::int FROM cloud_resources r WHERE r.cloud_account_id = a.id) AS resources FROM cloud_accounts a";

    @SuppressWarnings("unchecked")
    private static Row dress(Row a) {
        var good = new HashMap<String, Integer>();
        var bad = new HashMap<String, Integer>();
        for (var c : (List<Map<String, Object>>) a.remove("checks")) { good.merge((String) c.get("severity"), ((Number) c.get("passed")).intValue(), Integer::sum); bad.merge((String) c.get("severity"), ((Number) c.get("failed")).intValue(), Integer::sum); }
        var score = Scoring.checks(good, bad);
        return a.with("score", score == null ? null : Math.round(score));
    }

    @Transactional(readOnly = true)
    public List<Row> accounts() { return db.list(VIEW + " ORDER BY a.display_name").stream().map(CloudService::dress).toList(); }

    private Row account(UUID id) { return db.find("SELECT * FROM cloud_accounts WHERE id = :id FOR UPDATE", "id", id).orElseThrow(() -> ApiException.missing("Account")); }

    @Transactional
    public Row add(String name, String arn, List<String> regions) {
        var m = java.util.regex.Pattern.compile("^arn:aws[a-z-]*:iam::(\\d{12}):role/[\\w+=,.@/-]+$").matcher(arn);
        if (!m.matches()) throw ApiException.invalid("Enter the full name of a role, such as arn:aws:iam::123456789012:role/aegis-one-readonly. Users and root accounts are not accepted.");
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM cloud_accounts WHERE account_ref = :r)", "r", m.group(1))) throw ApiException.conflict("This account is already connected.");
        var id = db.one("INSERT INTO cloud_accounts (organization_id, account_ref, display_name, role_arn, regions) VALUES (app.current_org(), :r, :n, :a, :g) RETURNING id", "r", m.group(1), "n", name.strip(), "a", arn, "g", regions.toArray(String[]::new)).id("id");
        audit.log("cloud.account_added", m.group(1));
        return dress(db.one(VIEW + " WHERE a.id = :id", "id", id));
    }

    @Transactional
    public void remove(UUID id) {
        var a = account(id);
        db.change("DELETE FROM cloud_accounts WHERE id = :id", "id", id);
        audit.log("cloud.account_removed", a.text("account_ref"));
    }

    @Transactional
    public Map<String, Object> assess(UUID id) {
        var a = account(id);
        if (!redis.within("cloud:" + id, 2)) throw ApiException.busy("A check was just started. Wait a minute.");
        order(a);
        audit.log("cloud.check_started", a.text("account_ref"));
        return Map.of("status", "queued");
    }

    private void order(Row a) {
        var job = new LinkedHashMap<String, Object>();
        job.put("organization_id", a.id("organization_id"));
        job.put("account_id", a.id("id"));
        job.put("account_ref", a.text("account_ref"));
        job.put("role_arn", a.text("role_arn"));
        job.put("external_id", a.id("external_id"));
        job.put("regions", a.get("regions"));
        job.put("issued_at", Instant.now().getEpochSecond());
        var text = db.json(job);
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() { @Override public void afterCommit() { redis.add(JOBS, Map.of("job", text, "signature", Crypto.sign(text, settings.cloudSigningKey()))); } });
    }

    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public List<Map<String, Object>> checks() {
        var all = new LinkedHashMap<String, Map<String, Object>>();
        for (var a : db.list("SELECT checks FROM cloud_accounts ORDER BY display_name")) for (var c : (List<Map<String, Object>>) a.get("checks"))
            all.merge((String) c.get("code"), new LinkedHashMap<>(c), (x, y) -> { for (var k : List.of("passed", "failed")) x.put(k, ((Number) x.get(k)).intValue() + ((Number) y.get(k)).intValue()); return x; });
        return List.copyOf(all.values());
    }

    private static final String FINDING = "SELECT f.id, f.check_code, f.category, f.severity, f.status, f.title, f.resource, f.region, f.evidence, f.remediation, f.first_seen_at, f.last_seen_at FROM cloud_findings f";

    @Transactional(readOnly = true)
    public Map<String, Object> findings(String severity, String status, Integer limit, String cursor) {
        return db.page(FINDING + " WHERE f.status = ANY (cast(:status AS text[])) AND (cardinality(cast(:severity AS text[])) = 0 OR f.severity = ANY (cast(:severity AS text[])))", Sql.rank("severity") + ", resource, id", limit, cursor, "severity", Db.set(severity), "status", Db.set(status == null || status.isEmpty() ? "open" : status));
    }

    @Transactional(readOnly = true)
    public Map<String, Object> resources(String q, Integer limit, String cursor) {
        return db.page("SELECT r.id, r.arn, r.resource_type AS type, r.configuration ->> 'name' AS name, r.region, (SELECT count(*)::int FROM cloud_findings f WHERE f.cloud_resource_id = r.id AND f.status = 'open') AS open_findings FROM cloud_resources r WHERE r.arn ILIKE :q", "open_findings DESC, arn", limit, cursor, "q", Db.like(q));
    }

    @Transactional
    public Row decide(UUID id, String status) {
        var f = db.find("UPDATE cloud_findings SET status = :s WHERE id = :id AND status <> 'resolved' RETURNING resource", "id", id, "s", status).orElseThrow(() -> ApiException.missing("Finding"));
        audit.log("cloud.finding_changed", f.text("resource"), Map.of("to", status));
        return db.one(FINDING + " WHERE f.id = :id", "id", id);
    }

    @Scheduled(fixedDelay = 2000)
    public void collect() { if (jobs.enabled()) take(); }

    public void take() {
        redis.group(RESULTS, GROUP);
        for (var m : redis.take(RESULTS, GROUP, 10)) {
            var text = m.fields().getOrDefault("result", "");
            if (!Crypto.same(Crypto.sign(text, settings.cloudSigningKey()), m.fields().get("signature"))) log.warn("a cloud result without a valid signature was dropped");
            else try {
                @SuppressWarnings("unchecked") var result = (Map<String, Object>) db.mapper().readValue(text, Map.class);
                if (result.get("organization_id") != null) jobs.inside(UUID.fromString((String) result.get("organization_id")), () -> store(result));
            } catch (RuntimeException e) { log.error("a cloud result could not be stored", e); }
            redis.done(RESULTS, GROUP, m.id());
        }
    }

    @SuppressWarnings("unchecked")
    private void store(Map<String, Object> outcome) {
        var id = UUID.fromString((String) outcome.get("account_id"));
        var a = db.find("SELECT * FROM cloud_accounts WHERE id = :id FOR UPDATE", "id", id).orElse(null);
        if (a == null) return; // removed in the meantime
        if (!"completed".equals(outcome.get("status"))) {
            db.change("UPDATE cloud_accounts SET status = CASE WHEN last_assessed_at IS NULL THEN 'pending' ELSE 'error' END, last_error = :e WHERE id = :id", "id", id, "e", outcome.get("error"));
            notifier.changed();
            return;
        }
        var start = Instant.now();
        for (var r : (List<Map<String, Object>>) outcome.get("resources")) {
            var c = new LinkedHashMap<>((Map<String, Object>) r.getOrDefault("configuration", Map.of()));
            c.put("name", r.get("name"));
            db.change("""
                INSERT INTO cloud_resources (organization_id, cloud_account_id, arn, resource_type, region, configuration, last_seen_at) VALUES (app.current_org(), :a, :arn, :t, :r, cast(:c AS jsonb), :now)
                ON CONFLICT (organization_id, arn) DO UPDATE SET cloud_account_id = excluded.cloud_account_id, configuration = excluded.configuration, region = excluded.region, last_seen_at = excluded.last_seen_at""", "a", id, "arn", r.get("arn"), "t", r.get("type"), "r", r.get("region"), "c", c, "now", start);
        }
        db.change("DELETE FROM cloud_resources WHERE cloud_account_id = :a AND last_seen_at < :now", "a", id, "now", start); // its findings go with it
        var fresh = new ArrayList<String>();
        for (var f : (List<Map<String, Object>>) outcome.get("findings")) {
            var row = db.one("""
                INSERT INTO cloud_findings (organization_id, cloud_account_id, cloud_resource_id, check_code, category, severity, title, resource, region, evidence, remediation, last_seen_at)
                VALUES (app.current_org(), :a, (SELECT id FROM cloud_resources WHERE arn = :arn), :code, :cat, :sev, :title, :res, :reg, cast(:ev AS jsonb), :fix, :now)
                ON CONFLICT (organization_id, cloud_account_id, cloud_resource_id, check_code) DO UPDATE SET status = CASE WHEN cloud_findings.status = 'accepted' THEN 'accepted' ELSE 'open' END, resolved_at = NULL, title = excluded.title, evidence = excluded.evidence, remediation = excluded.remediation, severity = excluded.severity, last_seen_at = excluded.last_seen_at
                RETURNING first_seen_at >= :now - interval '1 second' AS fresh""", "a", id, "arn", f.get("arn"), "code", f.get("check_code"), "cat", f.get("category"), "sev", f.get("severity"), "title", f.get("title"), "res", f.get("resource"), "reg", f.get("region"), "ev", f.get("evidence"), "fix", f.get("remediation"), "now", start);
            if (row.is("fresh") && "critical".equals(f.get("severity"))) fresh.add(f.get("resource") + ": " + f.get("title"));
        }
        db.change("UPDATE cloud_findings SET status = 'resolved', resolved_at = now() WHERE cloud_account_id = :a AND last_seen_at < :now AND status = 'open'", "a", id, "now", start);
        db.change("UPDATE cloud_accounts SET status = 'connected', last_error = NULL, last_assessed_at = :now, checks = cast(:c AS jsonb) WHERE id = :a", "a", id, "now", start, "c", db.json(outcome.get("checks")));
        for (var t : fresh) notifier.tell("cloud", t, "/cloud", "cloud:manage", true);
        notifier.changed();
    }

    /** Connected accounts are checked every day. */
    @Scheduled(cron = "0 25 3 * * *")
    public void nightly() {
        if (jobs.mine("cloud", 3600)) jobs.each("active_organizations", org -> db.list("SELECT * FROM cloud_accounts WHERE status IN ('connected', 'error')").forEach(this::order));
    }
}
