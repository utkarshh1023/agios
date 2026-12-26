package com.aegisone.threatmonitoring;

import com.aegisone.audit.Audit;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Redis;
import com.aegisone.platform.Settings;
import com.aegisone.platform.Tenant;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.CRC32;

/** Log sources, incoming logs, events and the settings of detection rules. */
@Service
public class MonitoringService {
    static final int MAX_RECORDS = 500;
    static final long MAX_BACKLOG = 500_000;
    private final Db db;
    private final RuleCatalog catalog;
    private final Audit audit;
    private final Redis redis;
    private final Settings settings;
    private final Jobs jobs;

    MonitoringService(Db db, RuleCatalog catalog, Audit audit, Redis redis, Settings settings, Jobs jobs) { this.db = db; this.catalog = catalog; this.audit = audit; this.redis = redis; this.settings = settings; this.jobs = jobs; }

    @Transactional(readOnly = true)
    public Map<String, Object> events(String q, String category, String outcome, Integer limit, String cursor) {
        return db.page("""
            SELECT id, occurred_at, source_kind, category, action, outcome, host, username, host(source_ip) AS source_ip, source_country, message, raw FROM security_events
            WHERE occurred_at > now() - interval '30 days' AND (:q = '%%' OR message ILIKE :q OR host ILIKE :q OR username ILIKE :q OR host(source_ip) ILIKE :q)
            AND (cardinality(cast(:category AS text[])) = 0 OR category = ANY (cast(:category AS text[]))) AND (cardinality(cast(:outcome AS text[])) = 0 OR outcome = ANY (cast(:outcome AS text[])))""".replace("%%", "%"),
            "occurred_at DESC, id", limit, cursor, "q", Db.like(q), "category", Db.set(category), "outcome", Db.set(outcome));
    }

    // --- Rules ---

    @SuppressWarnings("unchecked")
    private Map<String, Object> view(Map<String, Object> rule, Row own, int alerts) {
        var set = own == null ? Map.<String, Object>of() : (Map<String, Object>) own.get("parameters");
        var r = new LinkedHashMap<>(rule);
        r.put("enabled", own == null || own.is("enabled"));
        r.put("severity", own == null ? rule.get("severity") : own.get("severity"));
        r.put("alerts_30_days", alerts);
        r.put("parameters", ((List<Map<String, Object>>) rule.get("parameters")).stream().map(p -> { var x = new LinkedHashMap<>(p); x.put("value", set.getOrDefault(p.get("name"), x.remove("default"))); return x; }).toList());
        return r;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> rules() {
        var own = new java.util.HashMap<String, Row>();
        db.list("SELECT * FROM detection_rules").forEach(r -> own.put(r.text("rule_code"), r));
        var counts = new java.util.HashMap<String, Integer>();
        db.list("SELECT rule_code, count(*)::int AS n FROM alerts WHERE rule_code IS NOT NULL AND first_seen_at > now() - interval '30 days' GROUP BY 1").forEach(r -> counts.put(r.text("rule_code"), r.number("n")));
        return catalog.all().values().stream().map(r -> view(r, own.get(r.get("code")), counts.getOrDefault(r.get("code"), 0))).toList();
    }

    @SuppressWarnings("unchecked")
    @Transactional
    public Map<String, Object> changeRule(String code, Boolean enabled, Map<String, Integer> parameters) {
        var rule = catalog.get(code);
        if (rule == null) throw ApiException.missing("Rule");
        var own = db.find("SELECT * FROM detection_rules WHERE rule_code = :c FOR UPDATE", "c", code).orElse(null);
        var values = new LinkedHashMap<String, Object>(own == null ? Map.of() : (Map<String, Object>) own.get("parameters"));
        for (var e : (parameters == null ? Map.<String, Integer>of() : parameters).entrySet()) {
            var p = ((List<Map<String, Object>>) rule.get("parameters")).stream().filter(x -> x.get("name").equals(e.getKey())).findFirst().orElseThrow(() -> ApiException.invalid("Unknown setting: " + e.getKey()));
            int min = ((Number) p.get("minimum")).intValue(), max = ((Number) p.get("maximum")).intValue();
            if (e.getValue() == null || e.getValue() < min || e.getValue() > max) throw ApiException.invalid(p.get("label") + " must be a whole number from " + min + " to " + max + ".");
            values.put(e.getKey(), e.getValue());
        }
        boolean on = enabled != null ? enabled : own == null || own.is("enabled");
        db.change("""
            INSERT INTO detection_rules (organization_id, rule_code, enabled, severity, parameters) VALUES (app.current_org(), :c, :e, :s, cast(:p AS jsonb))
            ON CONFLICT (organization_id, rule_code) DO UPDATE SET enabled = excluded.enabled, parameters = excluded.parameters, updated_at = now()""", "c", code, "e", on, "s", own == null ? rule.get("severity") : own.get("severity"), "p", values);
        audit.log("rule.changed", code, Map.of("enabled", String.valueOf(on), "settings", db.json(values)));
        return view(rule, db.one("SELECT * FROM detection_rules WHERE rule_code = :c", "c", code), 0);
    }

    @Transactional
    public Row suppress(String code, String field, String value, String reason) {
        if (catalog.get(code) == null) throw ApiException.missing("Rule");
        db.change("INSERT INTO detection_rules (organization_id, rule_code, severity) VALUES (app.current_org(), :c, :s) ON CONFLICT DO NOTHING", "c", code, "s", catalog.get(code).get("severity"));
        var r = db.one("INSERT INTO detection_suppressions (organization_id, rule_code, field, value, reason, created_by) VALUES (app.current_org(), :c, :f, :v, :r, app.current_user_id()) RETURNING id, rule_code, field, value, reason, created_at", "c", code, "f", field, "v", value.strip(), "r", reason.strip());
        audit.log("rule.exception_added", code, Map.of("field", field, "value", value));
        return r;
    }

    @Transactional(readOnly = true)
    public List<Row> suppressions() { return db.list("SELECT id, rule_code, field, value, reason, created_at FROM detection_suppressions ORDER BY created_at DESC"); }

    @Transactional
    public void unsuppress(UUID id) {
        var r = db.find("DELETE FROM detection_suppressions WHERE id = :id RETURNING rule_code", "id", id).orElseThrow(() -> ApiException.missing("Exception"));
        audit.log("rule.exception_removed", r.text("rule_code"));
    }

    @Transactional(readOnly = true)
    public List<Row> models() { return db.list("SELECT name, version, algorithm, status, dataset, trained_at, metrics, coalesce(metrics ->> 'limits', '') AS limits FROM ml_models WHERE status <> 'retired' AND metrics ?? 'f1' ORDER BY name, version"); }

    // --- Sources ---

    private static final String SOURCE = """
        SELECT s.id, s.name, s.kind, s.key_prefix, s.is_active, (SELECT max(received_at) FROM security_events e WHERE e.source_id = s.id AND e.occurred_at > now() - interval '30 days') AS last_seen_at,
               (SELECT count(*)::int FROM security_events e WHERE e.source_id = s.id AND e.occurred_at > now() - interval '1 day') AS events_24h FROM log_sources s""";

    @Transactional(readOnly = true)
    public List<Row> sources() { return db.list(SOURCE + " ORDER BY s.name"); }

    /** The key names its organization, so it can be looked up inside that organization only. */
    private static String newKey() { return "aeg_" + Caller.current().organizationId().toString().replace("-", "") + "_" + Crypto.token(); }
    private static String shown(String key) { return "aeg_" + key.substring(37, 43); }

    @Transactional
    public Map<String, Object> addSource(String name, String kind, String timezone) {
        try { java.time.ZoneId.of(timezone); } catch (java.time.DateTimeException e) { throw ApiException.invalid("Unknown time zone."); }
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM log_sources WHERE name = :n)", "n", name.strip())) throw ApiException.conflict("There is already a source with this name.");
        var key = newKey();
        var id = db.one("INSERT INTO log_sources (organization_id, name, kind, timezone, key_hash, key_prefix) VALUES (app.current_org(), :n, :k, :z, :h, :p) RETURNING id", "n", name.strip(), "k", kind, "z", timezone, "h", Crypto.sha256(key), "p", shown(key)).id("id");
        audit.log("source.created", name);
        return Map.of("source", db.one(SOURCE + " WHERE s.id = :id", "id", id), "key", key);
    }

    @Transactional
    public Map<String, Object> replaceKey(UUID id) {
        var key = newKey();
        var s = db.find("UPDATE log_sources SET key_hash = :h, key_prefix = :p WHERE id = :id RETURNING name", "id", id, "h", Crypto.sha256(key), "p", shown(key)).orElseThrow(() -> ApiException.missing("Source"));
        audit.log("source.key_replaced", s.text("name"));
        return Map.of("source", db.one(SOURCE + " WHERE s.id = :id", "id", id), "key", key);
    }

    @Transactional
    public void switchSource(UUID id, boolean active) {
        var s = db.find("UPDATE log_sources SET is_active = :a WHERE id = :id RETURNING name", "id", id, "a", active).orElseThrow(() -> ApiException.missing("Source"));
        audit.log(active ? "source.switched_on" : "source.switched_off", s.text("name"));
    }

    // --- Incoming logs ---

    public String stream(UUID organization) {
        var crc = new CRC32();
        crc.update(organization.toString().getBytes(StandardCharsets.UTF_8));
        return "aegis:ingest:" + crc.getValue() % settings.shards();
    }

    /** Puts records on the queue. "Accepted" means stored safely in the queue, not judged yet. */
    public int ingest(String key, String kind, List<Object> records) {
        UUID organization;
        try {
            if (key == null || !key.matches("aeg_[0-9a-f]{32}_.{20,100}")) throw new IllegalArgumentException();
            organization = UUID.fromString(key.substring(4, 36).replaceFirst("(.{8})(.{4})(.{4})(.{4})(.{12})", "$1-$2-$3-$4-$5"));
        } catch (IllegalArgumentException e) { throw ApiException.unauthorized("Unknown or switched-off source key."); }
        var source = Tenant.as(organization, null, () -> jobs.transaction(() -> db.find("SELECT s.id, s.kind FROM log_sources s JOIN organizations o ON o.id = s.organization_id WHERE s.key_hash = :h AND s.is_active AND o.status = 'active'", "h", Crypto.sha256(key)))).orElseThrow(() -> ApiException.unauthorized("Unknown or switched-off source key."));
        if (!source.text("kind").equals(kind)) throw ApiException.invalid("This key belongs to a source of type " + source.text("kind") + ".");
        if (records.isEmpty() || records.size() > MAX_RECORDS) throw ApiException.invalid("Send 1 to " + MAX_RECORDS + " records at a time.");
        if (!redis.within("ingest:" + source.id("id"), settings.apiLimit())) throw ApiException.busy("Too many batches. Send larger ones less often.");
        var stream = stream(organization);
        if ((Long) redis.call("XLEN", stream) > MAX_BACKLOG) throw new ApiException(503, "queue_full", "The queue is full. Keep the records and try again later.");
        for (int i = 0; i < records.size(); i += 100)
            redis.add(stream, Map.of("organization_id", organization.toString(), "source_id", source.text("id"), "kind", kind, "received_at", Instant.now().toString(), "records", db.json(new ArrayList<>(records.subList(i, Math.min(records.size(), i + 100))))));
        return records.size();
    }

    // --- Storage of events ---

    /** Makes the monthly partitions before they are needed. */
    @EventListener(ApplicationReadyEvent.class)
    @Scheduled(cron = "0 5 1 * * *")
    public void partitions() {
        jobs.transaction(() -> { for (int i = 0; i < 3; i++) db.one("SELECT 1 AS ok FROM app.ensure_event_partition(cast(:m AS date))", "m", LocalDate.now().plusMonths(i).toString()); return null; });
    }

    /** Drops whole months that are past the retention period. */
    @Scheduled(cron = "0 35 1 * * *")
    public void retention() { if (jobs.mine("retention", 3600)) jobs.transaction(() -> db.one("SELECT app.drop_old_events(:d) AS dropped", "d", settings.eventDays())); }
}
