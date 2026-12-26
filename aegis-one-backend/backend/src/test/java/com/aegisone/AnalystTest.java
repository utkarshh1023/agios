package com.aegisone;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** With the real analyst service in between; the stub in front of it only passes the calls on. */
class AnalystTest extends ApiTest {
    static final int PORT_PY = Stack.port();
    static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();

    @BeforeAll
    static void service() throws IOException {
        var p = new ProcessBuilder("python3", "-m", "uvicorn", "aegis.analyst:app", "--port", String.valueOf(PORT_PY)).directory(new File("../intelligence")).redirectErrorStream(true).redirectOutput(new File("/tmp/aegis-analyst.log"));
        p.environment().put("INTERNAL_TOKEN", "internal-token-0123456789012345678901234567890123456789");
        var process = p.start();
        Runtime.getRuntime().addShutdownHook(new Thread(process::destroy));
        pass();
        AssetsTest.until(() -> { try { return forward("GET", "/health", "", "").status() == 200; } catch (IllegalStateException e) { return false; } });
    }

    @AfterEach
    void reset() { pass(); }

    static void pass() { Stubs.ANSWERS.put("/v1/", c -> forward(c.method(), c.path(), c.body(), c.headers().getOrDefault("Authorization", List.of("")).getFirst())); }

    static Stubs.Reply forward(String method, String path, String body, String token) {
        try {
            var r = HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + PORT_PY + path)).header("Authorization", token.isEmpty() ? "none" : token).header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
            return new Stubs.Reply(r.statusCode(), r.body());
        } catch (IOException | InterruptedException e) { throw new IllegalStateException(e); }
    }

    @Test
    void answersComeFromStoredRecords() {
        Browser b = owner("Analyst One"), viewer = member(b, "VIEWER"), analyst = member(b, "ANALYST"), other = owner("Analyst Two");
        viewer.post("/ai/chat", map("question", "Hello?")).is(403);
        assertEquals("not_available", b.post("/ai/chat", map("question", "What should I fix first?")).is(200).text("/messages/1/statements/0/kind"));
        var incident = b.post("/incidents", map("title", "Strange sign-in", "summary", "Maya signed in from Brazil.", "severity", "critical")).is(201).text("/id");
        var c = b.post("/ai/chat", map("question", "What should I fix first?")).is(200).body();
        assertEquals("What should I fix first?", c.at("/messages/0/text").asString());
        var s = c.at("/messages/1/statements/0");
        assertEquals("confirmed_finding", s.path("kind").asString());
        assertTrue(s.path("text").asString().contains("Maya signed in from Brazil."));
        assertEquals("/incidents/" + incident, s.at("/sources/0/link").asString());
        assertEquals("Offline analyst", c.at("/messages/1/provider").asString());
        var again = b.post("/ai/chat", map("conversation_id", c.path("id").asString(), "question", "And the incidents today?")).is(200).body();
        assertEquals(4, again.path("messages").size());

        // Conversations belong to one person, and records to one organization.
        assertEquals(0, analyst.get("/ai/conversations").is(200).body().size());
        analyst.post("/ai/chat", map("conversation_id", c.path("id").asString(), "question", "x?")).is(404);
        analyst.delete("/ai/conversations/" + c.path("id").asString()).is(404);
        assertFalse(other.post("/ai/chat", map("question", "Which incidents are open?")).is(200).body().toString().contains("Maya"));
        assertEquals(3, b.get("/ai/usage").is(200).body().path("questions_today").asInt());
        b.delete("/ai/conversations/" + c.path("id").asString()).is(204);
        assertEquals(1, b.get("/ai/conversations").body().size());
        b.post("/ai/chat", map("question", "x".repeat(1001))).is(400);
    }

    @Test
    void coreDropsWhatNoRecordSupports() {
        var b = owner("Analyst Three");
        var id = b.post("/incidents", map("title", "Real one", "severity", "low")).is(201).text("/id");
        Stubs.ANSWERS.put("/v1/answer", c -> new Stubs.Reply(200, """
            {"provider":"anthropic","model":"m","sent_externally":true,"input_tokens":10,"output_tokens":5,"dropped":0,"statements":[
             {"kind":"confirmed_finding","text":"Invented breach","sources":["made-up"]},{"kind":"confirmed_finding","text":"No source","sources":[]},{"kind":"boast","text":"Odd kind","sources":["%1$s"]},{"kind":"confirmed_finding","text":"The real one","sources":["%1$s"]}]}""".formatted(id)));
        var said = b.post("/ai/chat", map("question", "Anything?")).is(200).body().at("/messages/1/statements");
        Stubs.ANSWERS.remove("/v1/answer");
        assertEquals(1, said.size());
        assertEquals("The real one", said.at("/0/text").asString());
        assertEquals(15, b.get("/ai/usage").body().path("tokens_month").asInt());
    }

    @Test
    void anOutsideProviderNeedsTheOwnersConsent() {
        Browser b = owner("Analyst Four"), admin = member(b, "SECURITY_ADMIN");
        Stubs.CALLS.clear();
        b.post("/ai/chat", map("question", "One?")).is(200);
        admin.put("/ai/consent", map("allowed", true)).is(403);
        b.put("/ai/consent", map("allowed", true)).is(204);
        b.post("/ai/chat", map("question", "Two?")).is(200);
        var sent = Stubs.CALLS.stream().filter(c -> c.path().equals("/v1/answer")).map(c -> JSON.readTree(c.body()).path("external_consent").asBoolean()).toList();
        assertEquals(List.of(false, true), sent);
        assertTrue(b.get("/ai/usage").body().path("consent").asBoolean());
        Stubs.ANSWERS.put("/v1/answer", c -> new Stubs.Reply(403, "{}"));
        assertTrue(b.post("/ai/chat", map("question", "Three?")).is(409).text("/detail").contains("owner"));
        Stubs.ANSWERS.put("/v1/answer", c -> new Stubs.Reply(502, "{}"));
        b.post("/ai/chat", map("question", "Four?")).is(503);
        Stubs.ANSWERS.remove("/v1/answer");
        assertEquals(2, b.get("/ai/conversations").body().size(), "a failed question leaves nothing behind");
    }
}
