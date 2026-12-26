package com.aegisone;

import com.aegisone.assets.ScanService;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Redis;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AssetsTest extends ApiTest {
    @Autowired ScanService scans;
    @Autowired Redis redis;

    static void until(BooleanSupplier done) {
        for (int i = 0; i < 400; i++) { if (done.getAsBoolean()) return; try { Thread.sleep(25); } catch (InterruptedException e) { throw new IllegalStateException(e); } }
        throw new AssertionError("it did not happen in 10 seconds");
    }

    static String asset(Browser b, String kind, String name) { return b.post("/assets", map("kind", kind, "name", name)).is(201).text("/id"); }

    @Test
    void systemsCanBeAddedChangedFoundAndRemoved() {
        var b = owner("Assets One");
        var id = b.post("/assets", map("kind", "domain", "name", "Shop.Example.com.", "criticality", 5)).is(201).text("/id");
        assertEquals("shop.example.com", b.get("/assets/" + id).is(200).text("/name"));
        assertEquals("unknown", b.get("/assets/" + id).text("/status"));
        b.post("/assets", map("kind", "domain", "name", "shop.example.com")).is(409);
        b.post("/assets", map("kind", "domain", "name", "https://shop.example.com/x")).is(400);
        b.post("/assets", map("kind", "ip", "name", "300.1.1.1")).is(400);
        b.post("/assets", map("kind", "server", "name", "db", "criticality", 9)).is(400);
        b.patch("/assets/" + id, map("criticality", 2, "expected_ports", List.of(22, 443), "owner_id", b.session.at("/user/id").asString())).is(200);
        var a = b.get("/assets/" + id).body();
        assertEquals(2, a.path("criticality").asInt());
        assertEquals("Owner of Assets One", a.at("/owner/full_name").asString());
        assertEquals(1, b.get("/assets?q=SHOP").body().path("total").asInt());
        assertEquals(0, b.get("/assets?q=sh%25p").body().path("total").asInt(), "wildcards are plain text");
        assertEquals(0, b.get("/assets?kind=database").body().path("total").asInt());
        b.delete("/assets/" + id).is(204);
        b.get("/assets/" + id).is(404);
        assertEquals(201, b.post("/assets", map("kind", "domain", "name", "shop.example.com")).status(), "a removed system can come back");
        assertTrue(b.get("/audit-logs").body().toString().contains("asset.removed"));
    }

    @Test
    void rolesAndOtherOrganizationsAreKeptOut() {
        Browser one = owner("Assets Two"), two = owner("Assets Three"), viewer = member(one, "VIEWER"), analyst = member(one, "ANALYST");
        var id = asset(one, "server", "web-01");
        viewer.get("/assets/" + id).is(200);
        viewer.post("/assets", map("kind", "server", "name", "x")).is(403);
        viewer.post("/assets/" + id + "/scan", null).is(403);
        analyst.delete("/assets/" + id).is(403);
        analyst.post("/scan-authorizations", map("scope_value", "example.com")).is(403);
        two.get("/assets/" + id).is(404);
        two.patch("/assets/" + id, map("criticality", 1)).is(404);
        two.delete("/assets/" + id).is(404);
        two.put("/assets/" + id + "/software", map("items", List.of())).is(404);
        two.post("/assets/" + asset(two, "server", "mine") + "/links", map("to_asset_id", id, "relation", "connects_to")).is(404);
        // A member of another organization cannot be made the owner either.
        assertNotEquals(200, one.patch("/assets/" + id, map("owner_id", two.session.at("/user/id").asString())).status());
        assertEquals(1, two.get("/assets").body().path("total").asInt());
    }

    @Test
    void connectionsNeedAReasonForAWeakness() {
        var b = owner("Assets Four");
        String web = asset(b, "server", "web"), db = asset(b, "database", "orders");
        b.post("/assets/" + web + "/links", map("to_asset_id", db, "relation", "connects_to", "weakness", "weak_access_control")).is(400);
        b.post("/assets/" + web + "/links", map("to_asset_id", web, "relation", "connects_to")).is(400);
        var link = b.post("/assets/" + web + "/links", map("to_asset_id", db, "relation", "connects_to", "weakness", "weak_access_control", "note", "Shared password", "fix", "Give it its own account")).is(200).text("/links/0/id");
        assertEquals("web", b.get("/assets/" + db).text("/links/0/asset_name"));
        b.delete("/asset-links/" + link).is(204);
        b.delete("/asset-links/" + link).is(404);
    }

    private String proven(Browser b, String domain) {
        var p = b.post("/scan-authorizations", map("scope_value", domain)).is(201).body();
        var id = p.path("id").asString();
        b.post("/scan-authorizations/" + id + "/verify", null).is(409); // nothing in the DNS yet
        Stubs.TXT.put(domain, p.path("challenge").asString());
        assertEquals("verified", b.post("/scan-authorizations/" + id + "/verify", null).is(200).text("/status"));
        return id;
    }

    private void result(Map<String, Object> outcome, String key) {
        var text = JSON.writeValueAsString(outcome);
        redis.add("aegis:scan:results", Map.of("result", text, "signature", Crypto.sign(text, key)));
        scans.take();
    }

    @Test
    void nothingIsScannedWithoutProofOfOwnership() {
        var b = owner("Assets Five");
        var id = asset(b, "domain", "a.five.example");
        assertTrue(b.post("/assets/" + id + "/scan", null).is(409).text("/detail").contains("Prove"));
        b.post("/scan-authorizations", map("scope_value", "co.uk")).is(400);
        b.post("/scan-authorizations", map("scope_value", "com")).is(400);
        var proof = proven(b, "five.example");
        var other = asset(b, "domain", "notfive.example"); // ends with the same letters, but is another domain
        b.post("/assets/" + other + "/scan", null).is(409);
        long before = (Long) redis.call("XLEN", "aegis:scan:jobs");
        b.post("/assets/" + id + "/scan", null).is(202);
        assertEquals(before + 3, (Long) redis.call("XLEN", "aegis:scan:jobs"));
        b.post("/assets/" + id + "/scan", null).is(409); // not again right away
        var scan = Stack.query("SELECT id FROM asset_scans WHERE asset_id = '" + id + "' LIMIT 1");
        b.delete("/scan-authorizations/" + proof).is(204);
        assertEquals(1L, redis.call("SISMEMBER", "aegis:scan:stopped", scan), "removing the proof stops running scans");
        Stack.sql("DELETE FROM asset_scans WHERE asset_id = '" + id + "'");
        b.post("/assets/" + id + "/scan", null).is(409);
        assertTrue(b.get("/scan-authorizations").body().isEmpty());
    }

    @Test
    void quietHoursPauseChecks() {
        Browser b = owner("Assets Seven"), analyst = member(b, "ANALYST"), other = owner("Assets Eight");
        proven(b, "seven.example");
        var id = asset(b, "domain", "seven.example");
        assertFalse(b.get("/scan-quiet-hours").is(200).body().path("enabled").asBoolean());
        int hour = java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).getHour();
        var now = map("enabled", true, "start_hour", (hour + 23) % 24, "end_hour", (hour + 2) % 24, "timezone", "UTC");
        analyst.put("/scan-quiet-hours", now).is(403);
        b.put("/scan-quiet-hours", map("enabled", true, "start_hour", 9, "end_hour", 9, "timezone", "UTC")).is(400);
        b.put("/scan-quiet-hours", map("enabled", true, "start_hour", 9, "end_hour", 24, "timezone", "UTC")).is(400);
        b.put("/scan-quiet-hours", map("enabled", true, "start_hour", 9, "end_hour", 10, "timezone", "Mars/Base")).is(400);
        b.put("/scan-quiet-hours", now).is(200);
        assertTrue(b.post("/assets/" + id + "/scan", null).is(409).text("/detail").contains("paused"));
        assertFalse(other.get("/scan-quiet-hours").body().path("enabled").asBoolean(), "another organization keeps its own");
        b.put("/scan-quiet-hours", map("enabled", true, "start_hour", (hour + 2) % 24, "end_hour", (hour + 23) % 24, "timezone", "UTC")).is(200);
        b.post("/assets/" + id + "/scan", null).is(202);
        assertTrue(b.get("/audit-logs").body().toString().contains("scans.quiet_hours_changed"));
    }

    @Test
    void aRemovedDnsRecordStopsNewScans() {
        var b = owner("Assets Six");
        proven(b, "six.example");
        var id = asset(b, "domain", "six.example");
        Stubs.TXT.remove("six.example");
        assertTrue(b.post("/assets/" + id + "/scan", null).is(409).text("/detail").contains("no longer"));
    }

    @Test
    void signedResultsAreStoredAndNewPortsRaiseAnAlert() {
        var b = owner("Assets Seven");
        proven(b, "seven.example");
        var id = asset(b, "domain", "seven.example");
        var org = b.session.at("/organization/id").asString();
        b.post("/assets/" + id + "/scan", null).is(202);
        java.util.function.Function<String, String> scan = kind -> Stack.query("SELECT id FROM asset_scans WHERE asset_id = '" + id + "' AND kind = '" + kind + "' AND status = 'queued'");
        java.util.function.BiFunction<String, List<Integer>, Map<String, Object>> ports = (s, open) -> map("organization_id", org, "scan_id", s, "status", "completed", "error", null, "result", map("address", "198.51.100.7",
            "data", map("services", open.stream().map(p -> map("port", p, "name", p == 443 ? "https" : "postgres", "expected", p == 443)).toList()),
            "checks", List.of(map("code", "services", "severity", "high", "passed", open.size() == 1, "detail", "Open: " + open))));
        var s = scan.apply("services");
        result(ports.apply(s, List.of(443)), "a-key-that-is-not-the-right-one-0123456789");
        assertEquals("queued", Stack.query("SELECT status FROM asset_scans WHERE id = '" + s + "'"), "a forged result is dropped");
        result(ports.apply(s, List.of(443)), "scan-signing-key-0123456789012345678901234567890123456789");
        JsonNode a = b.get("/assets/" + id).body();
        assertEquals("healthy", a.path("status").asString());
        assertTrue(a.path("internet_exposed").asBoolean());
        assertEquals("198.51.100.7", a.at("/dns/0/value").asString());
        assertEquals("Only expected services are reachable", a.at("/checks/0/title").asString());
        assertEquals(0, b.get("/alerts").body().path("total").asInt(), "the first look is not a change");

        Stack.sql("UPDATE asset_scans SET status = 'completed', finished_at = now(), queued_at = now() - interval '1 day' WHERE asset_id = '" + id + "'");
        b.post("/assets/" + id + "/scan", null).is(202);
        result(ports.apply(scan.apply("services"), List.of(443, 5432)), "scan-signing-key-0123456789012345678901234567890123456789");
        var alert = b.get("/alerts").body().at("/items/0");
        assertEquals("surface", alert.path("origin").asString());
        assertTrue(alert.path("title").asString().contains("5432"));
        assertTrue(b.get("/assets/" + id).body().path("changes").toString().contains("5432"));
    }

    @Test
    void filesAndTicketsForLiveUpdates() throws Exception {
        var b = owner("Assets Eight");
        var id = asset(b, "server", "live");
        var ticket = b.post("/live/ticket", null).is(200).text("/ticket");
        var heard = new java.util.concurrent.LinkedBlockingQueue<String>();
        var listener = new java.net.http.WebSocket.Listener() {
            @Override public java.util.concurrent.CompletionStage<?> onText(java.net.http.WebSocket w, CharSequence data, boolean last) { heard.add(data.toString()); w.request(1); return null; }
            @Override public java.util.concurrent.CompletionStage<?> onClose(java.net.http.WebSocket w, int code, String reason) { heard.add("closed " + code); return null; }
        };
        var address = java.net.URI.create("ws://localhost:" + port + "/api/v1/live?ticket=" + ticket);
        var socket = java.net.http.HttpClient.newHttpClient().newWebSocketBuilder().buildAsync(address, listener).get();
        until(() -> { b.post("/incidents", map("title", "Ping", "severity", "low")).is(201); return !heard.isEmpty(); });
        assertEquals("{\"type\":\"changed\"}", heard.poll(5, java.util.concurrent.TimeUnit.SECONDS));
        heard.clear();
        java.net.http.HttpClient.newHttpClient().newWebSocketBuilder().buildAsync(address, listener).get(); // the same ticket again
        assertEquals("closed 4401", heard.poll(5, java.util.concurrent.TimeUnit.SECONDS));
        socket.abort();
        assertFalse(id.isEmpty());
    }
}
