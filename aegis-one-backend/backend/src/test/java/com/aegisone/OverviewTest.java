package com.aegisone;

import com.aegisone.cloudsecurity.CloudService;
import com.aegisone.dashboard.DashboardService;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Redis;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Dashboard, cloud, attack paths, compliance, reports and search. */
class OverviewTest extends ApiTest {
    static final String KEY = "cloud-signing-key-0123456789012345678901234567890123456789";
    @Autowired CloudService cloud;
    @Autowired DashboardService dashboard;
    @Autowired Redis redis;

    private static JsonNode control(Browser b, String framework, String reference) { for (var c : b.get("/compliance/controls?framework=" + framework).is(200).body()) if (c.path("reference").asString().equals(reference)) return c; throw new AssertionError(reference); }

    private void send(Map<String, Object> outcome, String key) {
        var text = JSON.writeValueAsString(outcome);
        redis.add("aegis:cloud:results", Map.of("result", text, "signature", Crypto.sign(text, key)));
        cloud.take();
    }

    @Test
    void anEmptyOrganizationGetsNoInventedNumbers() {
        var b = owner("Overview One");
        var o = b.get("/dashboard/overview").is(200).body();
        assertTrue(o.at("/score/score").isNull());
        assertEquals("not enough data", o.at("/score/band").asString());
        assertTrue(o.at("/score/factors/cloud").isNull());
        assertEquals(100, o.at("/score/factors/access").asInt());
        assertEquals(0, o.path("active_threats").asInt());
        assertEquals("Add your first system", o.at("/next_steps/0/title").asString());
        assertEquals(24, b.get("/dashboard/threat-trends?days=1").is(200).body().size());
        assertEquals(30, b.get("/dashboard/threat-trends?days=30").is(200).body().size());
        b.get("/dashboard/threat-trends?days=5").is(400);
        assertEquals(0, b.get("/attack-paths").is(200).body().path("items").size());
        assertEquals(0, b.get("/cloud/accounts").is(200).body().size());
        assertTrue(b.get("/reports").is(200).body().path("items").isEmpty());
    }

    @Test
    void weightsMustMakeAHundred() {
        Browser b = owner("Overview Two"), analyst = member(b, "ANALYST");
        var w = map("vulnerabilities", 40, "threats", 20, "exposure", 10, "cloud", 10, "access", 20);
        analyst.put("/dashboard/security-score/weights", w).is(403);
        assertEquals(40, b.put("/dashboard/security-score/weights", w).is(200).body().at("/weights/vulnerabilities").asInt());
        w.put("access", 30);
        b.put("/dashboard/security-score/weights", w).is(400);
        b.put("/dashboard/security-score/weights", map("vulnerabilities", 100)).is(400);
        w.put("access", null);
        b.put("/dashboard/security-score/weights", w).is(400);
    }

    @Test
    void dailySnapshotsShowTheChange() {
        var b = owner("Overview Three");
        dashboard.snapshots();
        var org = b.session.at("/organization/id").asString();
        assertEquals("1", Stack.query("SELECT count(*) FROM security_score_snapshots WHERE organization_id = '" + org + "'"));
        Stack.sql("INSERT INTO security_score_snapshots (organization_id, score, coverage, factors, formula_version, calculated_at) VALUES ('" + org + "', 64, 80, '{}', '1', now() - interval '7 days')");
        assertEquals(64, b.get("/dashboard/overview").is(200).body().path("previous_score").asInt());
    }

    @Test
    void cloudResultsBecomeFindingsPathsAndControls() {
        Browser b = owner("Overview Four"), viewer = member(b, "VIEWER"), other = owner("Overview Five");
        for (var bad : List.of("arn:aws:iam::123456789012:root", "arn:aws:iam::123456789012:user/x", "AKIAIOSFODNN7EXAMPLE")) b.post("/cloud/accounts", map("display_name", "x", "role_arn", bad)).is(400);
        var arn = "arn:aws:iam::123456789012:role/aegis-one-readonly";
        viewer.post("/cloud/accounts", map("display_name", "x", "role_arn", arn)).is(403);
        b.post("/cloud/accounts", map("display_name", "x", "role_arn", arn, "regions", List.of("nowhere"))).is(400);
        var account = b.post("/cloud/accounts", map("display_name", "Production", "role_arn", arn)).is(201).body();
        var id = account.path("id").asString();
        assertEquals("pending", account.path("status").asString());
        assertEquals(36, account.path("external_id").asString().length());
        b.post("/cloud/accounts", map("display_name", "Again", "role_arn", arn)).is(409);
        other.post("/cloud/accounts/" + id + "/assess", null).is(404);
        redis.call("DEL", "aegis:cloud:jobs");
        b.post("/cloud/accounts/" + id + "/assess", null).is(202);
        var job = ((List<?>) ((List<?>) ((List<?>) redis.call("XRANGE", "aegis:cloud:jobs", "-", "+")).getFirst()).get(1)).stream().map(String::valueOf).toList();
        var order = job.get(job.indexOf("job") + 1);
        assertEquals(Crypto.sign(order, KEY), job.get(job.indexOf("signature") + 1));
        assertEquals(account.path("external_id"), JSON.readTree(order).path("external_id"));

        var org = b.session.at("/organization/id").asString();
        send(map("organization_id", org, "account_id", id, "status", "failed", "error", "AWS refused access to the role."), KEY);
        assertEquals("AWS refused access to the role.", b.get("/cloud/accounts").text("/0/last_error"));
        String web = "arn:aws:ec2:ap-south-1:123456789012:instance/i-1", role = "arn:aws:iam::123456789012:role/web-role", bucket = "arn:aws:s3:::invoices";
        var done = map("organization_id", org, "account_id", id, "status", "completed", "error", null,
            "checks", List.of(map("code", "IAM_WILDCARD", "category", "Access", "title", "No role may do everything", "severity", "high", "passed", 3, "failed", 1), map("code", "CLOUDTRAIL_ON", "category", "Logging", "title", "Recorded", "severity", "high", "passed", 1, "failed", 0)),
            "findings", List.of(map("check_code", "IAM_WILDCARD", "category", "Access", "severity", "high", "title", "This role may do too much.", "arn", role, "resource", "web-role", "region", "global", "evidence", map("action", "s3:*"), "remediation", "Limit it.")),
            "resources", List.of(
                map("arn", web, "type", "ec2:instance", "name", "web", "region", "ap-south-1", "configuration", map("kind", "server", "value", 2, "links", List.of(map("from", "internet", "to", web, "relation", "can_access", "note", "Port 22 is open.", "weakness", "public_exposure", "fix", "Close port 22 of web to the internet."), map("from", web, "to", role, "relation", "has_access_to", "note", "Runs with it.", "weakness", null, "fix", null)))),
                map("arn", role, "type", "iam:role", "name", "web-role", "region", "global", "configuration", map("kind", "iam_role", "value", 2, "links", List.of(map("from", role, "to", bucket, "relation", "can_access", "note", "s3:* on everything", "weakness", "excessive_permission", "fix", "Limit the role web-role to what it needs.")))),
                map("arn", bucket, "type", "s3:bucket", "name", "invoices", "region", "ap-south-1", "configuration", map("kind", "storage", "value", 4, "links", List.of()))));
        send(done, "not-the-right-key-not-the-right-key-not-the-right-key");
        assertEquals("pending", b.get("/cloud/accounts").text("/0/status"), "a forged result is dropped");
        send(done, KEY);
        var a = b.get("/cloud/accounts").body().path(0);
        assertEquals("connected", a.path("status").asString());
        assertEquals(80, a.path("score").asInt());
        assertEquals(3, a.path("resources").asInt());
        assertEquals(1, b.get("/cloud/findings").body().path("total").asInt());
        assertEquals(1, b.get("/cloud/resources").body().at("/items/0/open_findings").asInt());

        var paths = b.get("/attack-paths").is(200).body();
        assertEquals("Internet to invoices", paths.at("/items/0/name").asString());
        assertEquals(3, paths.at("/items/0/steps").size());
        var fix = String.join(",", paths.at("/best_fix/edge_ids").valueStream().map(JsonNode::asString).toList());
        assertEquals(0, b.get("/attack-paths?without=" + java.net.URLEncoder.encode(fix, java.nio.charset.StandardCharsets.UTF_8)).is(200).body().path("items").size());
        assertEquals(0, other.get("/attack-graph").body().path("nodes").size());

        assertEquals("fail", control(b, "ISO27001", "8.2").path("automated_result").asString());
        assertEquals("pass", control(b, "ISO27001", "8.15").path("automated_result").asString());
        // Accepting is a decision, and it survives the next check. What is gone is closed.
        var finding = b.get("/cloud/findings").text("/items/0/id");
        viewer.patch("/cloud/findings/" + finding, map("status", "accepted")).is(403);
        b.patch("/cloud/findings/" + finding, map("status", "accepted")).is(200);
        send(done, KEY);
        assertEquals(1, b.get("/cloud/findings?status=accepted").body().path("total").asInt());
        b.patch("/cloud/findings/" + finding, map("status", "open")).is(200);
        done.put("findings", List.of());
        send(done, KEY);
        assertEquals(0, b.get("/cloud/findings").body().path("total").asInt());
        other.delete("/cloud/accounts/" + id).is(404);
        b.delete("/cloud/accounts/" + id).is(204);
        assertEquals(0, b.get("/cloud/findings?status=resolved").body().path("total").asInt());
    }

    @Test
    void attackPathsUseTheInventory() {
        var b = owner("Overview Six");
        String web = AssetsTest.asset(b, "server", "front"), db = AssetsTest.asset(b, "database", "customers");
        b.patch("/assets/" + db, map("criticality", 5)).is(200);
        b.post("/assets/" + web + "/links", map("to_asset_id", db, "relation", "connects_to", "weakness", "weak_access_control", "note", "One shared password", "fix", "Give each service its own account.")).is(200);
        assertEquals(0, b.get("/attack-paths").body().path("items").size(), "nothing reaches the web server yet");
        Stack.sql("UPDATE assets SET internet_exposed = true, facts = '{\"services\":[{\"port\":443,\"name\":\"https\",\"expected\":true}]}' WHERE id = '" + web + "'");
        var p = b.get("/attack-paths").is(200).body();
        assertEquals("Internet to customers", p.at("/items/0/name").asString());
        assertEquals("Give each service its own account.", p.at("/best_fix/fix").asString());
        assertEquals(web, b.get("/attack-graph").body().at("/nodes/1/asset_id").asString().equals(web) ? web : b.get("/attack-graph").body().at("/nodes/0/asset_id").asString());
    }

    @Test
    void controlsJoinAutomaticAndHumanResults() {
        Browser b = owner("Overview Seven"), analyst = member(b, "ANALYST");
        var frameworks = b.get("/compliance/frameworks").is(200).body();
        assertEquals(3, frameworks.size());
        for (var f : frameworks) assertEquals(!f.path("code").asString().equals("CIS"), f.path("available").asBoolean());
        var mfa = control(b, "ISO27001", "8.5");
        assertEquals("fail", mfa.path("automated_result").asString(), "the analyst has no two-step sign-in");
        assertEquals("not_met", mfa.path("status").asString());
        assertEquals("/settings/members", mfa.path("fix_link").asString());
        var backups = control(b, "ISO27001", "8.13");
        assertEquals("to_review", backups.path("status").asString());
        var path = "/compliance/controls/" + backups.path("id").asString();
        analyst.put(path + "/review", map("result", "met", "note", "Tested")).is(403);
        b.put(path + "/review", map("result", "met")).is(400);
        assertEquals("met", b.put(path + "/review", map("result", "met", "note", "Restore test in March")).is(200).text("/status"));
        // A person cannot talk away a failed check.
        assertEquals("not_met", b.put("/compliance/controls/" + mfa.path("id").asString() + "/review", map("result", "met", "note", "Trust me")).is(200).text("/status"));
        var body = "--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"restore.txt\"\r\n\r\nall fine\r\n--XX--\r\n".getBytes();
        var e = b.call("POST", path + "/evidence", body, "Content-Type", "multipart/form-data; boundary=XX").is(200).text("/evidence/0/id");
        assertEquals("all fine", b.get("/compliance/evidence/" + e + "/download").raw().body());
        var other = owner("Overview Eight");
        other.get("/compliance/evidence/" + e + "/download").is(404);
        assertEquals("to_review", control(other, "ISO27001", "8.13").path("status").asString());
        assertEquals("pass", control(other, "ISO27001", "8.5").path("automated_result").asString());
    }

    @Test
    void reportsAreSnapshots() {
        Browser b = owner("Overview Nine"), viewer = member(b, "VIEWER"), other = owner("Overview Ten");
        var incident = b.post("/incidents", map("title", "Lost laptop", "summary", "Left in a taxi.", "severity", "medium")).is(201).text("/id");
        viewer.post("/reports", map("kind", "executive")).is(403);
        b.post("/reports", map("kind", "nonsense")).is(400);
        for (var kind : List.of("executive", "vulnerability", "incident", "cloud", "compliance")) {
            var r = b.post("/reports", map("kind", kind)).is(201).body();
            var c = viewer.get("/reports/" + r.path("id").asString() + "/content").is(200).body();
            assertFalse(c.path("sections").isEmpty());
            assertTrue(c.path("subtitle").asString().startsWith("Overview Nine. "));
            for (var s : c.path("sections")) for (var row : s.at("/table/rows")) assertEquals(s.at("/table/head").size(), row.size());
            other.get("/reports/" + r.path("id").asString() + "/content").is(404);
        }
        var report = b.post("/reports", map("kind", "incident", "incident_id", incident)).is(201).text("/id");
        b.patch("/incidents/" + incident + "/status", map("status", "resolved", "resolution", "Found again.")).is(200);
        var text = b.get("/reports/" + report + "/content").body().toString();
        assertTrue(text.contains("Left in a taxi.") && !text.contains("Found again."));
        assertEquals(6, b.get("/reports").body().path("total").asInt());
    }

    @Test
    void searchFindsWhatTheRoleMayRead() {
        Browser b = owner("Overview Eleven"), other = owner("Overview Twelve");
        AssetsTest.asset(b, "server", "Zebra-01");
        b.post("/incidents", map("title", "Zebra is slow", "severity", "low")).is(201);
        assertEquals(2, b.get("/search?q=zebra").is(200).body().size());
        assertEquals(0, other.get("/search?q=zebra").body().size());
        assertEquals(0, b.get("/search?q=%25%25").body().size());
        assertEquals(0, b.get("/search?q=z").body().size());
        new Browser().get("/search?q=zebra").is(401);
        assertEquals("ok", new Browser().get("/health/ready").is(200).text("/status"));
    }

    @Test
    void metricsAreOnlyForMonitoring() throws Exception {
        var http = java.net.http.HttpClient.newHttpClient();
        var page = java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://localhost:" + port + "/internal/metrics"));
        assertEquals(401, http.send(page.build(), java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode());
        var id = AssetsTest.asset(owner("Overview Fourteen"), "server", "x");
        var text = http.send(page.header("Authorization", "Bearer internal-token-0123456789012345678901234567890123456789").build(), java.net.http.HttpResponse.BodyHandlers.ofString()).body();
        assertTrue(text.contains("aegis_http_requests_total{method=\"POST\",route=\"/api/v1/assets\",status=\"201\"}"), text);
        assertTrue(text.contains("aegis_queue_waiting{queue=\"ingest\"}"));
        assertFalse(text.contains(id));
        for (var line : text.lines().toList()) assertTrue(line.matches("[a-z_]+(\\{[^}]*(\\{[^}]*}[^}]*)*})? [0-9]+"), line);
    }
}
