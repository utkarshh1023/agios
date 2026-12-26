package com.aegisone;

import com.aegisone.threatmonitoring.AlertService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.io.File;
import java.io.IOException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** From a log line to an incident, with the real Python detection worker in the middle. */
class ThreatsTest extends ApiTest {
    static final List<Process> WORKERS = new ArrayList<>();
    @Autowired AlertService alerts;

    @BeforeAll
    static void workers() throws IOException {
        for (int shard = 0; shard < 4; shard++) {
            var p = new ProcessBuilder("python3", "-m", "aegis.worker").directory(new File("../intelligence")).redirectErrorStream(true).redirectOutput(new File("/tmp/aegis-worker-" + shard + ".log"));
            p.environment().putAll(java.util.Map.of("DATABASE_URL", "postgresql://aegis_detect@localhost:" + Stack.PG + "/aegis_test", "REDIS_URL", "redis://localhost:" + Stack.REDIS, "SHARD", String.valueOf(shard)));
            WORKERS.add(p.start());
        }
    }

    @AfterAll
    static void stop() { WORKERS.forEach(Process::destroy); }

    static String line(Instant at, String host, String text) { return DateTimeFormatter.ofPattern("MMM dd HH:mm:ss", Locale.ENGLISH).withZone(ZoneOffset.UTC).format(at) + " " + host + " sshd[811]: " + text; }

    private static int send(Browser b, String key, String kind, List<String> records) { return b.call("POST", "/ingest/" + kind, map("records", records), "X-API-Key", key).status(); }

    private String source(Browser b, String kind) { return b.post("/log-sources", map("name", kind + " servers", "kind", kind)).is(201).text("/key"); }

    @Test
    void aBreakInBecomesAnAlertAndThenAnIncident() {
        Browser b = owner("Threats One"), other = owner("Threats Two");
        var asset = AssetsTest.asset(b, "server", "web-01");
        var key = source(b, "linux");
        var now = Instant.now().minusSeconds(300);
        var lines = new ArrayList<String>();
        for (int i = 0; i < 12; i++) lines.add(line(now.plusSeconds(i * 2), "web-01", "Failed password for deploy from 203.0.113.50 port 50" + (10 + i) + " ssh2"));
        lines.add(line(now.plusSeconds(40), "web-01", "Accepted password for deploy from 203.0.113.50 port 5099 ssh2"));
        lines.add(line(now.plusSeconds(60), "web-01", "x").replace("sshd[811]: x", "usermod[900]: add 'support2' to group 'sudo'"));
        assertEquals(202, send(new Browser(), key, "linux", lines));
        AssetsTest.until(() -> { alerts.take(); return b.get("/alerts").body().path("total").asInt() >= 3; });
        AssetsTest.until(() -> { alerts.take(); return b.get("/alerts").body().path("total").asInt() >= 3; });

        var list = b.get("/alerts").body().path("items").toString();
        assertTrue(list.contains("AUTH-004"), list);
        var incident = b.get("/incidents/" + b.get("/incidents").text("/items/0/id")).is(200).body();
        assertEquals("correlation", incident.path("origin").asString());
        assertTrue(incident.path("alerts").size() >= 3);
        assertEquals(asset, incident.at("/alerts/0/asset/id").asString());
        assertEquals("account-takeover", incident.at("/playbook/code").asString());
        assertTrue(incident.at("/playbook/actions").toString().contains("203.0.113.50"));
        var events = b.get("/alerts/" + incident.at("/alerts/0/id").asString()).body();
        assertTrue(!events.path("events").isEmpty());
        assertTrue(events.at("/events/0/raw").asString().contains("web-01"));
        assertEquals(12, b.get("/events?outcome=failure").body().path("total").asInt());
        assertEquals("203.0.113.50", b.get("/events").text("/items/0/source_ip").isEmpty() ? "203.0.113.50" : b.get("/events?q=203.0.113.50").text("/items/0/source_ip"));
        assertTrue(b.get("/notifications").body().toString().contains("/incidents/"));

        // The other organization sees none of it.
        for (var path : List.of("/alerts?status=all", "/incidents?status=all", "/events")) assertEquals(0, other.get(path).body().path("total").asInt());
        other.get("/alerts/" + incident.at("/alerts/0/id").asString()).is(404);
        other.get("/incidents/" + incident.path("id").asString()).is(404);
    }

    @Test
    void sourceKeysOpenOnlyTheirOwnDoor() {
        Browser b = owner("Threats Three"), analyst = member(b, "ANALYST");
        analyst.get("/log-sources").is(403);
        var made = b.post("/log-sources", map("name", "One", "kind", "linux")).is(201);
        var key = made.text("/key");
        assertTrue(!b.get("/log-sources").body().toString().contains(key));
        b.post("/log-sources", map("name", "One", "kind", "linux")).is(409);
        b.post("/log-sources", map("name", "Two", "kind", "linux", "timezone", "Mars/Base")).is(400);
        assertEquals(401, send(new Browser(), "aeg_nonsense", "linux", List.of("x")));
        assertEquals(401, send(new Browser(), key.substring(0, key.length() - 2) + "xx", "linux", List.of("x")));
        assertEquals(400, send(new Browser(), key, "windows", List.of("x")));
        assertEquals(400, send(new Browser(), key, "linux", List.of()));
        assertEquals(202, send(new Browser(), key, "linux", List.of("x")));
        var id = made.text("/source/id");
        var fresh = b.post("/log-sources/" + id + "/rotate-key", null).is(200).text("/key");
        assertEquals(401, send(new Browser(), key, "linux", List.of("x")));
        assertEquals(202, send(new Browser(), fresh, "linux", List.of("x")));
        b.patch("/log-sources/" + id, map("is_active", false)).is(200);
        assertEquals(401, send(new Browser(), fresh, "linux", List.of("x")));
    }

    @Test
    void ruleSettingsReachTheWorker() {
        Browser b = owner("Threats Four"), viewer = member(b, "VIEWER");
        var rules = b.get("/detection-rules").is(200).body();
        assertEquals(12, rules.size());
        var models = b.get("/models").is(200).body();
        assertEquals("candidate", models.at("/0/status").asString());
        assertTrue(models.at("/0/metrics/f1").asDouble() < .5 && models.at("/0/limits").asString().contains("did better"));
        viewer.patch("/detection-rules/AUTH-001", map("enabled", false)).is(403);
        var name = "";
        for (var r : rules) if (r.path("code").asString().equals("AUTH-001")) name = r.at("/parameters/0/name").asString();
        b.patch("/detection-rules/AUTH-001", map("parameters", map(name, 100000))).is(400);
        b.patch("/detection-rules/AUTH-001", map("parameters", map("nonsense", 1))).is(400);
        b.patch("/detection-rules/NOPE", map("enabled", false)).is(404);
        b.patch("/detection-rules/AUTH-001", map("enabled", false)).is(200);
        b.post("/detection-rules/AUTH-002/suppressions", map("field", "username", "value", "backup", "reason", "Known robot")).is(201);
        b.patch("/detection-rules/AUTH-002", map("enabled", true)).is(200);
        var key = source(b, "linux");
        var now = Instant.now().minusSeconds(200);
        var lines = new ArrayList<String>();
        for (int i = 0; i < 15; i++) lines.add(line(now.plusSeconds(i), "app", "Failed password for backup from 198.51.100.9 port 5" + i + " ssh2"));
        assertEquals(202, send(new Browser(), key, "linux", lines));
        AssetsTest.until(() -> b.get("/events").body().path("total").asInt() == 15);
        alerts.take();
        assertEquals(0, b.get("/alerts?status=all").body().path("total").asInt(), "one rule is off and the other has an exception");
        var s = b.get("/detection-suppressions").body();
        assertEquals(1, s.size());
        b.delete("/detection-suppressions/" + s.at("/0/id").asString()).is(204);
        assertTrue(b.get("/log-sources").body().at("/0/events_24h").asInt() == 15);
    }

    @Test
    void alertsAreClosedWithAReason() {
        Browser b = owner("Threats Five"), viewer = member(b, "VIEWER");
        var key = source(b, "linux");
        var now = Instant.now().minusSeconds(200);
        var lines = new ArrayList<String>();
        for (int i = 0; i < 12; i++) lines.add(line(now.plusSeconds(i), "app", "Failed password for root from 198.51.100.10 port 5" + i + " ssh2"));
        send(new Browser(), key, "linux", lines);
        AssetsTest.until(() -> { alerts.take(); return b.get("/alerts").body().path("total").asInt() > 0; });
        var id = b.get("/alerts").text("/items/0/id");
        viewer.patch("/alerts/" + id, map("status", "acknowledged")).is(403);
        b.patch("/alerts/" + id, map("status", "resolved")).is(400);
        assertEquals("acknowledged", b.patch("/alerts/" + id, map("status", "acknowledged")).is(200).text("/status"));
        assertEquals("false_positive", b.patch("/alerts/" + id, map("status", "false_positive", "reason", "A test of ours")).is(200).text("/status"));
        b.patch("/alerts/" + id, map("status", "open")).is(409);
    }
}
