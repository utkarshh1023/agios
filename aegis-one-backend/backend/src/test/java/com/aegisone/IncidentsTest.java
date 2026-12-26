package com.aegisone;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IncidentsTest extends ApiTest {
    @Autowired com.aegisone.threatmonitoring.AlertService alerts;

    private static String incident(Browser b, String title) { return b.post("/incidents", map("title", title, "severity", "high", "playbook", "account-takeover")).is(201).text("/id"); }

    /** Puts one alert into the database, as a detection would. */
    static String alert(Browser b, String title, String keys) {
        return Stack.query("INSERT INTO alerts (organization_id, origin, rule_code, certainty, title, explanation, severity, entity, first_seen_at, last_seen_at, correlation_keys) VALUES ('" + b.session.at("/organization/id").asString()
            + "', 'rule', 'AUTH-004', 'confirmed', '" + title + "', 'x', 'high', 'user:maya', now(), now(), '" + keys + "') RETURNING id");
    }

    private Answer upload(Browser b, String id, String name, byte[] data) {
        var out = new java.io.ByteArrayOutputStream();
        out.writeBytes(("--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\nContent-Type: text/html\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        out.writeBytes(data);
        out.writeBytes("\r\n--XX--\r\n".getBytes(StandardCharsets.UTF_8));
        return b.call("POST", "/incidents/" + id + "/evidence", out.toByteArray(), "Content-Type", "multipart/form-data; boundary=XX");
    }

    @Test
    void theWholeLifeOfAnIncident() {
        Browser b = owner("Incidents One"), analyst = member(b, "ANALYST"), viewer = member(b, "VIEWER");
        var id = incident(b, "Strange sign-in");
        assertEquals(1, b.get("/incidents/" + id).body().path("number").asInt());
        assertEquals(2, analyst.post("/incidents", map("title", "Second", "severity", "low")).is(201).body().path("number").asInt());
        viewer.post("/incidents/" + id + "/notes", map("body", "x")).is(403);
        analyst.post("/incidents/" + id + "/notes", map("body", "I am looking into it.")).is(200);
        analyst.patch("/incidents/" + id, map("assignee_id", analyst.session.at("/user/id").asString())).is(200);
        b.patch("/incidents/" + id, map("severity", "critical")).is(200);
        analyst.patch("/incidents/" + id + "/status", map("status", "resolved")).is(400);
        var done = analyst.patch("/incidents/" + id + "/status", map("status", "resolved", "resolution", "Password changed.")).is(200).body();
        assertEquals("Password changed.", done.path("resolution").asString());
        assertTrue(done.path("resolved_at").asString().length() > 10);
        assertEquals(5, done.path("timeline").size());
        assertEquals(1, b.get("/incidents").body().path("total").asInt());
        assertEquals(1, b.get("/incidents?q=inc-1&status=all").body().path("total").asInt());
        var again = b.patch("/incidents/" + id + "/status", map("status", "investigating")).is(200).body();
        assertTrue(again.path("resolved_at").isNull());
    }

    @Test
    void evidenceKeepsItsFingerprint() throws Exception {
        Browser b = owner("Incidents Two"), other = owner("Incidents Three");
        var id = incident(b, "Files");
        var e = upload(b, id, "../../etc/<bad>.html", "<script>alert(1)</script>".getBytes()).is(200).body().at("/evidence/0");
        assertEquals("_bad_.html", e.path("filename").asString());
        var download = b.get("/evidence/" + e.path("id").asString() + "/download");
        assertEquals(200, download.status());
        assertEquals("application/octet-stream", download.raw().headers().firstValue("Content-Type").orElse(""));
        assertTrue(download.raw().headers().firstValue("Content-Disposition").orElse("").startsWith("attachment"));
        assertEquals("<script>alert(1)</script>", download.raw().body());
        other.get("/evidence/" + e.path("id").asString() + "/download").is(404);
        upload(b, id, "empty.txt", new byte[0]).is(400);
        assertEquals(413, upload(b, id, "big.bin", new byte[11 * 1024 * 1024]).status());
        try (var files = Files.walk(storage)) { for (var f : files.filter(Files::isRegularFile).toList()) Files.writeString(f, "changed"); }
        b.get("/evidence/" + e.path("id").asString() + "/download").is(409);
    }

    @Test
    void aResponseNeedsAPersonWithAFreshCode() {
        Browser b = owner("Incidents Four"), analyst = member(b, "ANALYST"), other = owner("Incidents Five");
        var a = alert(b, "Break-in", "{user:maya,ip:203.0.113.4}");
        var id = b.post("/incidents", map("title", "Break-in", "severity", "critical", "alert_id", a)).is(201).text("/id");
        assertTrue(mailLink(b.email).contains("Critical incident"), "urgent incidents also go out by mail");
        b.post("/incidents", map("title", "Again", "severity", "low", "alert_id", a)).is(409);
        analyst.post("/incidents/" + id + "/actions", map("action_type", "disable_user", "target", "somebody-else")).is(400);
        var action = analyst.post("/incidents/" + id + "/actions", map("action_type", "disable_user", "target", "maya")).is(200).text("/actions/0/id");
        analyst.post("/incidents/" + id + "/actions", map("action_type", "disable_user", "target", "maya")).is(409);
        analyst.post("/response-actions/" + action + "/approve", map("code", "123456")).is(403);
        analyst.post("/response-actions/" + action + "/complete", map()).is(409);
        other.post("/response-actions/" + action + "/approve", map("code", "123456")).is(404);
        b.post("/response-actions/" + action + "/approve", map()).is(400);
        b.post("/response-actions/" + action + "/approve", map("code", b.code().equals("000000") ? "000001" : "000000")).is(400);
        b.sleepToNextCode();
        assertEquals("approved", b.post("/response-actions/" + action + "/approve", map("code", b.code())).is(200).text("/actions/0/status"));
        b.post("/response-actions/" + action + "/reject", null).is(409);
        var done = analyst.post("/response-actions/" + action + "/complete", map("result", "Disabled in the directory")).is(200).body();
        assertEquals("succeeded", done.at("/actions/0/status").asString());
        assertEquals("Done by Test ANALYST: Disabled in the directory", done.at("/actions/0/result").asString());
        assertTrue(b.get("/audit-logs").body().toString().contains("action.approved"));
    }

    @Test
    void anOldProposalCannotBeApproved() {
        var b = owner("Incidents Six");
        var id = b.post("/incidents", map("title", "Old", "severity", "high", "alert_id", alert(b, "Old", "{host:web-9}"))).is(201).text("/id");
        var action = b.post("/incidents/" + id + "/actions", map("action_type", "isolate_host", "target", "web-9")).is(200).text("/actions/0/id");
        Stack.sql("ALTER TABLE response_actions DISABLE TRIGGER USER", "UPDATE response_actions SET expires_at = now() - interval '1 minute' WHERE id = '" + action + "'", "ALTER TABLE response_actions ENABLE TRIGGER USER");
        assertEquals("expired", b.get("/incidents/" + id).text("/actions/0/status"));
        b.sleepToNextCode();
        b.post("/response-actions/" + action + "/approve", map("code", b.code())).is(409);
    }
}
