package com.aegisone.assets;

import com.aegisone.audit.Audit;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Redis;
import com.aegisone.platform.Settings;
import com.aegisone.threatmonitoring.AlertService;
import com.aegisone.vulnerabilities.VulnerabilityService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import javax.naming.NamingException;
import javax.naming.directory.InitialDirContext;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.stream.Collectors;

/** Proof of ownership, orders for the scanner, and what comes back from it. */
@Service
public class ScanService {
    private static final Logger log = LoggerFactory.getLogger(ScanService.class);
    static final String JOBS = "aegis:scan:jobs", RESULTS = "aegis:scan:results", GROUP = "core";
    static final Duration PROOF = Duration.ofDays(90);
    /** What to show for each check: when it passes, and how to fix it. */
    private static final Map<String, String[]> TEXTS = Map.of(
        "tls_valid", new String[]{"Certificate is valid for more than 21 days", "Renew the certificate, and set up automatic renewal."},
        "tls_modern", new String[]{"Only modern TLS is accepted", "Turn off TLS 1.0 and 1.1 in the web server settings."},
        "hsts", new String[]{"Browsers are told to always use HTTPS", "Send Strict-Transport-Security with a max-age of one year."},
        "csp", new String[]{"A content security policy limits scripts", "Start with a report-only policy, then enforce it."},
        "nosniff", new String[]{"Browsers do not guess file types", "Send X-Content-Type-Options: nosniff."},
        "services", new String[]{"Only expected services are reachable", "Close the port in the firewall, or allow known addresses only. If it is meant to be open, mark it as expected."});

    private final AssetRepository assets;
    private final VulnerabilityService vulnerabilities;
    private final AlertService alerts;
    private final Audit audit;
    private final Settings settings;
    private final Redis redis;
    private final Jobs jobs;
    private final Db db;

    ScanService(AssetRepository assets, VulnerabilityService vulnerabilities, AlertService alerts, Audit audit, Settings settings, Redis redis, Jobs jobs, Db db) {
        this.assets = assets; this.vulnerabilities = vulnerabilities; this.alerts = alerts; this.audit = audit; this.settings = settings; this.redis = redis; this.jobs = jobs; this.db = db;
    }

    private static final String PROOF_VIEW = "SELECT id, scope_kind, scope_value, method, CASE WHEN status = 'verified' AND expires_at <= now() THEN 'pending' ELSE status END AS status, challenge, verified_at, expires_at FROM scan_authorizations";

    @Transactional(readOnly = true)
    public List<Row> proofs() { return db.list(PROOF_VIEW + " WHERE status <> 'revoked' ORDER BY scope_value"); }

    @Transactional
    public Row addDomain(String domain) {
        domain = domain.strip().toLowerCase().replaceFirst("\\.$", "");
        if (!domain.matches("([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}")) throw ApiException.invalid("Enter a domain such as example.com, without https:// or a path.");
        if (PUBLIC_SUFFIXES.contains(domain)) throw ApiException.invalid("Nobody can own this whole domain. Enter your own domain below it.");
        var row = db.find("""
            INSERT INTO scan_authorizations (organization_id, scope_kind, scope_value, method, challenge, requested_by) VALUES (app.current_org(), 'domain', :d, 'dns_txt', :c, app.current_user_id())
            ON CONFLICT (organization_id, scope_kind, scope_value) DO UPDATE SET status = 'pending', challenge = excluded.challenge, verified_at = NULL, expires_at = NULL WHERE scan_authorizations.status = 'revoked' RETURNING id""",
            "d", domain, "c", "aegis-verify=" + Crypto.token()).orElseThrow(() -> ApiException.conflict("This domain is already in the list."));
        audit.log("domain.added", domain);
        return db.one(PROOF_VIEW + " WHERE id = :id", "id", row.id("id"));
    }

    private static final java.util.Set<String> PUBLIC_SUFFIXES = java.util.Set.of("co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "net.in", "gov.in", "ac.in", "com.au", "co.jp", "com.br", "com.sg", "co.za", "co.nz",
        "github.io", "vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com", "onrender.com", "fly.dev", "blogspot.com", "wordpress.com");

    private boolean published(String domain, String challenge) {
        var env = new Hashtable<String, String>(Map.of("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory", "java.naming.provider.url", settings.dnsUrl(), "com.sun.jndi.dns.timeout.initial", "2000", "com.sun.jndi.dns.timeout.retries", "2"));
        try {
            var context = new InitialDirContext(env);
            try {
                var records = context.getAttributes(domain, new String[]{"TXT"}).get("TXT");
                if (records != null) for (int i = 0; i < records.size(); i++) if (challenge.equals(records.get(i).toString().replace("\"", "").replace(" ", ""))) return true;
                return false;
            } finally { context.close(); }
        } catch (NamingException e) { return false; }
    }

    private Row proof(UUID id) { return db.find("SELECT * FROM scan_authorizations WHERE id = :id AND status <> 'revoked' FOR UPDATE", "id", id).orElseThrow(() -> ApiException.missing("Domain")); }

    @Transactional
    public Row verify(UUID id) {
        var p = proof(id);
        var domain = p.text("scope_value");
        if (!published(domain, p.text("challenge"))) throw ApiException.conflict("The record was not found at " + domain + ". New records can take an hour to appear. Then try again.");
        db.change("UPDATE scan_authorizations SET status = 'verified', verified_at = now(), expires_at = :e WHERE id = :id", "id", id, "e", Instant.now().plus(PROOF));
        db.change("UPDATE assets SET authorization_id = :id WHERE kind IN ('domain', 'application') AND (lower(name) = :d OR right(lower(name), length(:d) + 1) = '.' || :d)", "id", id, "d", domain);
        audit.log("domain.verified", domain);
        return db.one(PROOF_VIEW + " WHERE id = :id", "id", id);
    }

    @Transactional
    public void revoke(UUID id) {
        var p = proof(id);
        db.change("UPDATE scan_authorizations SET status = 'revoked' WHERE id = :id", "id", id);
        db.change("UPDATE assets SET authorization_id = NULL WHERE authorization_id = :id", "id", id);
        for (var s : db.list("SELECT id FROM asset_scans WHERE authorization_id = :id AND status IN ('queued', 'running')", "id", id)) redis.call("SADD", "aegis:scan:stopped", s.id("id").toString()); // running scans stop at once
        audit.log("domain.removed", p.text("scope_value"));
    }

    /** Hours in which nothing is checked, by hand or by plan. */
    public record QuietHours(boolean enabled, int startHour, int endHour, String timezone) {
        static final QuietHours NONE = new QuietHours(false, 8, 20, "UTC");
        boolean now(Instant at) {
            int hour = at.atZone(ZoneId.of(timezone)).getHour();
            return enabled && (startHour < endHour ? hour >= startHour && hour < endHour : hour >= startHour || hour < endHour);
        }
    }

    @Transactional(readOnly = true)
    public QuietHours quietHours() {
        var saved = db.value(String.class, "SELECT settings ->> 'quiet_hours' FROM organizations WHERE id = app.current_org()");
        return saved == null ? QuietHours.NONE : db.mapper().readValue(saved, QuietHours.class);
    }

    @Transactional
    public QuietHours setQuietHours(QuietHours q) {
        if (!ZoneId.getAvailableZoneIds().contains(q.timezone())) throw ApiException.invalid("Unknown time zone.");
        if (q.enabled() && q.startHour() == q.endHour()) throw ApiException.invalid("Start and end must differ, or nothing would ever be checked.");
        db.change("UPDATE organizations SET settings = settings || jsonb_build_object('quiet_hours', cast(:q AS jsonb)) WHERE id = app.current_org()", "q", db.json(q));
        audit.log("scans.quiet_hours_changed", q.enabled() ? "%02d:00 to %02d:00 %s".formatted(q.startHour(), q.endHour(), q.timezone()) : "off");
        return q;
    }

    @Transactional
    public Map<String, Object> scan(UUID id) {
        var a = assets.raw(id);
        var quiet = quietHours();
        if (quiet.now(Instant.now())) throw ApiException.conflict("Checks are paused from %02d:00 to %02d:00 (%s). Change this under Attack Surface, Proof of ownership.".formatted(quiet.startHour(), quiet.endHour(), quiet.timezone()));
        if (a.id("authorization_id") == null) throw ApiException.conflict("Prove that you own this system before checking it.");
        var p = proof(a.id("authorization_id"));
        if (!"verified".equals(p.text("status")) || !((Instant) p.get("expires_at")).isAfter(Instant.now())) throw ApiException.conflict("The proof of ownership has expired. Prove it again first.");
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM asset_scans WHERE asset_id = :id AND (status IN ('queued', 'running') OR queued_at > now() - interval '5 minutes'))", "id", id)) throw ApiException.conflict("This system was checked in the last minutes. Wait a little.");
        // The record must still be there: whoever sells a domain usually removes it.
        if ("dns_txt".equals(p.text("method")) && !published(p.text("scope_value"), p.text("challenge"))) throw ApiException.conflict("The proof of ownership is no longer in the DNS of " + p.text("scope_value") + ".");
        for (var kind : List.of("tls", "http_headers", "services")) {
            var scan = db.one("INSERT INTO asset_scans (organization_id, asset_id, kind, requested_by) VALUES (app.current_org(), :a, :k, app.current_user_id()) RETURNING id", "a", id, "k", kind).id("id");
            var job = new LinkedHashMap<String, Object>();
            job.put("organization_id", a.id("organization_id"));
            job.put("scan_id", scan);
            job.put("kind", kind);
            job.put("host", Objects.requireNonNullElse(a.text("address"), a.text("name")));
            job.put("scope_kind", p.text("scope_kind"));
            job.put("scope_value", p.text("scope_value"));
            job.put("issued_at", Instant.now().getEpochSecond());
            job.put("authorization_expires_at", ((Instant) p.get("expires_at")).getEpochSecond());
            job.put("expected_ports", a.get("expected_ports"));
            var text = db.json(job);
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override public void afterCommit() { redis.add(JOBS, Map.of("job", text, "signature", Crypto.sign(text, settings.scanSigningKey()))); }
            });
        }
        audit.log("asset.check_started", a.text("name"));
        return Map.of("status", "queued");
    }

    /** Takes signed results from the scanner. */
    @Scheduled(fixedDelay = 1000)
    public void collect() { if (jobs.enabled()) take(); }

    public void take() {
        redis.group(RESULTS, GROUP);
        for (var m : redis.take(RESULTS, GROUP, 20)) {
            var text = m.fields().getOrDefault("result", "");
            if (!Crypto.same(Crypto.sign(text, settings.scanSigningKey()), m.fields().get("signature"))) log.warn("a scan result without a valid signature was dropped");
            else {
                try {
                    @SuppressWarnings("unchecked") var result = (Map<String, Object>) db.mapper().readValue(text, Map.class);
                    if (result.get("organization_id") != null) jobs.inside(UUID.fromString((String) result.get("organization_id")), () -> store(result));
                } catch (RuntimeException e) { log.error("a scan result could not be stored", e); }
            }
            redis.done(RESULTS, GROUP, m.id());
        }
    }

    @SuppressWarnings("unchecked")
    private void store(Map<String, Object> outcome) {
        var id = UUID.fromString((String) outcome.get("scan_id"));
        var status = (String) outcome.get("status");
        var scan = db.find("UPDATE asset_scans SET status = :s, error = :e, result = cast(:r AS jsonb), finished_at = now() WHERE id = :id AND status IN ('queued', 'running') RETURNING asset_id, kind",
            "id", id, "s", status, "e", outcome.get("error"), "r", outcome.get("result")).orElse(null);
        if (scan == null || !"completed".equals(status)) return;
        var asset = db.find("SELECT * FROM assets WHERE id = :id AND archived_at IS NULL FOR UPDATE", "id", scan.id("asset_id")).orElse(null);
        if (asset == null) return;
        var result = (Map<String, Object>) outcome.get("result");
        var data = (Map<String, Object>) result.get("data");
        var facts = new LinkedHashMap<>((Map<String, Object>) asset.get("facts"));
        boolean first = !facts.containsKey("services");
        facts.put("address", result.get("address"));

        if (data.get("certificate") instanceof Map<?, ?> c) {
            var old = facts.get("tls") instanceof Map<?, ?> t ? t.get("expires_at") : null;
            facts.put("tls", Map.of("issuer", c.get("issuer"), "subject", asset.text("name"), "expires_at", c.get("expires_at"), "protocols", data.get("protocols")));
            if (old != null && !old.equals(c.get("expires_at"))) assets.changed(asset.id("id"), id, "Certificate", "valid until " + old.toString().substring(0, 10), "valid until " + c.get("expires_at").toString().substring(0, 10));
        }
        if (data.get("services") instanceof List<?> now) {
            var before = names((List<Map<String, Object>>) facts.getOrDefault("services", List.of()));
            var after = names((List<Map<String, Object>>) now);
            facts.put("services", now);
            if (!first) {
                for (var port : after.keySet()) if (!before.containsKey(port)) {
                    assets.changed(asset.id("id"), id, "Open port", null, port + " " + after.get(port).get("name"));
                    if (!Boolean.TRUE.equals(after.get(port).get("expected"))) alerts.raise("surface", "confirmed", "medium", "Port " + port + " (" + after.get(port).get("name") + ") opened on " + asset.text("name"),
                        "Port " + port + " answered from the internet in the last check and did not in the one before.", "asset:" + asset.text("name") + ":" + port, asset.id("id"), List.of("host:" + asset.text("name")), List.of("Close the port, or allow known addresses only."));
                }
                for (var port : before.keySet()) if (!after.containsKey(port)) assets.changed(asset.id("id"), id, "Open port", port + " " + before.get(port).get("name"), "closed");
            }
        }
        var fresh = ((List<Map<String, Object>>) result.get("checks")).stream().map(c -> {
            var t = TEXTS.getOrDefault((String) c.get("code"), new String[]{(String) c.get("detail"), ""});
            var x = new LinkedHashMap<>(c);
            x.put("title", t[0]);
            x.put("fix", t[1]);
            return (Map<String, Object>) x;
        }).toList();
        var codes = fresh.stream().map(c -> c.get("code")).collect(Collectors.toSet());
        var checks = new ArrayList<>(((List<Map<String, Object>>) asset.get("checks")).stream().filter(c -> !codes.contains(c.get("code"))).toList());
        checks.addAll(fresh);
        boolean reachable = facts.get("tls") != null || facts.get("services") instanceof List<?> s && !s.isEmpty();
        db.change("UPDATE assets SET checks = cast(:c AS jsonb), facts = cast(:f AS jsonb), internet_exposed = :r, last_scanned_at = now() WHERE id = :id", "id", asset.id("id"), "c", db.json(checks), "f", db.json(facts), "r", reachable);
        if (!Objects.equals(asset.get("internet_exposed"), reachable)) vulnerabilities.prioritize(asset.id("id"));
    }

    private static Map<Object, Map<String, Object>> names(List<Map<String, Object>> services) { return services.stream().collect(Collectors.toMap(s -> s.get("port"), s -> s, (a, b) -> a, LinkedHashMap::new)); }

    /** Once an hour: checks that are due, and orders that never came back. */
    @Scheduled(fixedDelay = 3_600_000, initialDelay = 120_000)
    public void schedule() {
        if (!jobs.mine("scans", 3000)) return;
        jobs.each("active_organizations", org -> {
            db.change("UPDATE asset_scans SET status = 'failed', error = 'the scanner did not answer', finished_at = now() WHERE status IN ('queued', 'running') AND queued_at < now() - interval '30 minutes'");
            for (var a : db.list("SELECT id FROM assets WHERE archived_at IS NULL AND authorization_id IS NOT NULL AND (last_scanned_at IS NULL OR last_scanned_at < now() - interval '1 day') AND NOT EXISTS (SELECT 1 FROM asset_scans s WHERE s.asset_id = assets.id AND s.queued_at > now() - interval '1 day') LIMIT 50")) {
                if (quietHours().now(Instant.now())) break; // tried again next hour
                try { scan(a.id("id")); } catch (ApiException e) { log.info("scheduled check of {} skipped: {}", a.id("id"), e.getMessage()); }
            }
        });
    }
}
