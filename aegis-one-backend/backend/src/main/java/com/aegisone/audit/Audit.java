package com.aegisone.audit;

import com.aegisone.platform.Caller;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * The audit trail. A change and its entry are one transaction: neither exists without the other. Each entry
 * carries the hash of the one before it, so an edited or missing entry breaks the chain.
 */
@Service
public class Audit {
    private static final String START = "0".repeat(64);
    private final Db db;

    Audit(Db db) { this.db = db; }

    @Transactional(propagation = Propagation.MANDATORY)
    public void log(String action, String target) { log(action, target, Map.of()); }

    @Transactional(propagation = Propagation.MANDATORY)
    public void log(String action, String target, Map<String, String> detail) {
        var c = Caller.currentOrNull();
        write(c == null ? null : c.userId(), c == null ? "AEGIS ONE" : c.name(), action, target, "success", c == null ? null : c.ip(), detail);
    }

    /** For someone who is not signed in yet, such as at sign-in. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void log(UUID actor, String name, String action, String outcome, String ip) { write(actor, name, action, null, outcome, ip, Map.of()); }

    /** In its own transaction: the refused request itself is rolled back. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void denied(String action) {
        var c = Caller.current();
        write(c.userId(), c.name(), action, null, "denied", c.ip(), Map.of());
    }

    private void write(UUID actor, String name, String action, String target, String outcome, String ip, Map<String, String> detail) {
        ip = db.one("SELECT host(cast(:ip AS inet)) AS ip FROM pg_advisory_xact_lock(hashtextextended('audit:' || app.current_org(), 0))", "ip", ip).text("ip"); // one entry at a time per organization, and the address in one spelling
        var previous = db.find("SELECT hash FROM audit_logs WHERE organization_id = app.current_org() ORDER BY id DESC LIMIT 1").map(r -> r.text("hash")).orElse(START);
        var at = Instant.now().truncatedTo(ChronoUnit.MICROS);
        action = cut(action, 64);
        target = cut(target, 80);
        db.change("""
            INSERT INTO audit_logs (organization_id, occurred_at, actor_id, actor_label, action, target_id, outcome, ip, detail, previous_hash, hash)
            VALUES (app.current_org(), :at, :actor, :name, :action, :target, :outcome, :ip, cast(:detail AS jsonb), :previous, :hash)""",
            "at", at, "actor", actor, "name", name, "action", action, "target", target, "outcome", outcome, "ip", ip, "detail", new TreeMap<>(detail),
            "previous", previous, "hash", hash(previous, at, name, action, target, outcome, ip, detail));
    }

    private String hash(String previous, Instant at, String name, String action, String target, String outcome, String ip, Map<?, ?> detail) {
        return Crypto.sha256(db.json(new Object[]{previous, at.toString(), name, action, target, outcome, ip, new TreeMap<>(detail)}));
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(String q, String outcome, Integer limit, String cursor) {
        return db.page("""
            SELECT id, occurred_at, actor_label AS actor, action, target_id, outcome, host(ip) AS ip, detail FROM audit_logs
            WHERE (actor_label ILIKE :q OR action ILIKE :q OR target_id ILIKE :q) AND (cardinality(cast(:outcome AS text[])) = 0 OR outcome = ANY (cast(:outcome AS text[])))""",
            "id DESC", limit, cursor, "q", Db.like(q), "outcome", Db.set(outcome));
    }

    @Transactional(readOnly = true)
    public Map<String, Object> verify() {
        var previous = START;
        long last = 0, checked = 0;
        while (true) {
            var rows = db.list("SELECT id, occurred_at, actor_label, action, target_id, outcome, host(ip) AS ip, detail, previous_hash, hash FROM audit_logs WHERE organization_id = app.current_org() AND id > :last ORDER BY id LIMIT 1000", "last", last);
            for (var r : rows) {
                var expected = hash(previous, (Instant) r.get("occurred_at"), r.text("actor_label"), r.text("action"), r.text("target_id"), r.text("outcome"), r.text("ip"), (Map<?, ?>) r.get("detail"));
                last = (Long) r.get("id");
                if (!previous.equals(r.text("previous_hash")) || !expected.equals(r.text("hash"))) return result(false, checked, last);
                previous = expected;
                checked++;
            }
            if (rows.size() < 1000) return result(true, checked, null);
        }
    }

    private static Map<String, Object> result(boolean intact, long checked, Long broken) {
        var map = new LinkedHashMap<String, Object>();
        map.put("intact", intact);
        map.put("checked", checked);
        map.put("first_broken_id", broken);
        return map;
    }

    private static String cut(String s, int max) { return s == null || s.length() <= max ? s : s.substring(0, max); }
}
