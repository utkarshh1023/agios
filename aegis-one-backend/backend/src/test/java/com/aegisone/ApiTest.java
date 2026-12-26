package com.aegisone;

import org.junit.jupiter.api.Assertions;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/** Tests speak HTTP to the running service, exactly like the console does. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
abstract class ApiTest {
    static final JsonMapper JSON = new JsonMapper();
    static final String PASSWORD = "correct horse battery";
    private static final AtomicInteger NUMBER = new AtomicInteger();
    static java.nio.file.Path storage;

    @LocalServerPort int port;

    @DynamicPropertySource
    static void settings(DynamicPropertyRegistry r) throws IOException {
        if (storage == null) storage = java.nio.file.Files.createTempDirectory("aegis-test");
        r.add("spring.datasource.url", () -> Stack.JDBC);
        r.add("spring.datasource.username", () -> "aegis_app");
        r.add("aegis.redis-url", () -> "redis://localhost:" + Stack.REDIS);
        r.add("aegis.mail.host", () -> "localhost");
        r.add("aegis.mail.port", () -> Stack.SMTP);
        r.add("aegis.mail.tls", () -> "false");
        for (var s : new String[]{"jwt-secret", "encryption-key", "scan-signing-key", "cloud-signing-key", "internal-token"}) r.add("aegis." + s, () -> s + "-0123456789012345678901234567890123456789");
        r.add("aegis.cookie-secure", () -> "false");
        r.add("aegis.login-limit", () -> "100000");
        r.add("aegis.api-limit", () -> "1000000");
        r.add("aegis.jobs", () -> "false"); // tests start background work themselves
        r.add("aegis.storage-dir", () -> storage.toString());
        r.add("aegis.dns-url", () -> "dns://localhost:" + Stubs.DNS_PORT);
        r.add("aegis.public-url", () -> "https://console.test");
        r.add("aegis.analyst-url", () -> "http://localhost:" + Stubs.PORT);
        r.add("aegis.feeds.osv", () -> "http://localhost:" + Stubs.PORT + "/osv");
        r.add("aegis.feeds.nvd", () -> "http://localhost:" + Stubs.PORT + "/nvd");
        r.add("aegis.feeds.kev", () -> "http://localhost:" + Stubs.PORT + "/kev");
        r.add("aegis.feeds.epss", () -> "http://localhost:" + Stubs.PORT + "/epss");
    }

    record Answer(int status, JsonNode body, HttpResponse<String> raw) {
        Answer is(int expected) { Assertions.assertEquals(expected, status, () -> raw.request().method() + " " + raw.uri().getPath() + " answered " + raw.body()); return this; }
        String text(String path) { return body.at(path).asString(); }
    }

    /** One browser: its own cookies, and the access token of whoever signed in. */
    class Browser {
        final CookieManager cookies = new CookieManager();
        final HttpClient http = HttpClient.newBuilder().cookieHandler(cookies).build();
        String token, email, secret;
        JsonNode session;

        Answer call(String method, String path, Object body, String... headers) {
            try {
                var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1" + path));
                if (token != null) request.header("Authorization", "Bearer " + token);
                for (int i = 0; i < headers.length; i += 2) request.header(headers[i], headers[i + 1]);
                if (body instanceof byte[] raw) request.method(method, HttpRequest.BodyPublishers.ofByteArray(raw));
                else if (body != null) request.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body instanceof String s ? s : JSON.writeValueAsString(body)));
                else request.method(method, HttpRequest.BodyPublishers.noBody());
                var r = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
                var json = r.headers().firstValue("Content-Type").orElse("").contains("json");
                return new Answer(r.statusCode(), json ? JSON.readTree(r.body()) : JSON.nullNode(), r);
            } catch (IOException | InterruptedException e) { throw new IllegalStateException(e); }
        }

        Answer get(String path) { return call("GET", path, null); }
        Answer post(String path, Object body) { return call("POST", path, body); }
        Answer patch(String path, Object body) { return call("PATCH", path, body); }
        Answer put(String path, Object body) { return call("PUT", path, body); }
        Answer delete(String path) { return call("DELETE", path, null); }
        String cookie(String name) { return cookies.getCookieStore().getCookies().stream().filter(c -> c.getName().equals(name)).map(java.net.HttpCookie::getValue).findFirst().orElse(null); }
        Answer refresh() { return accept(call("POST", "/auth/refresh", null, "X-CSRF-Token", String.valueOf(cookie("aegis_csrf")))); }

        Answer accept(Answer a) {
            if (a.status == 200 && a.body.has("access_token")) { session = a.body; token = a.text("/access_token"); }
            return a;
        }

        Answer login(String password) { return accept(post("/auth/login", map("email", email, "password", password))); }

        Browser signIn() {
            token = null;
            var a = login(PASSWORD);
            if (a.status == 202) { sleepToNextCode(); accept(post("/auth/mfa/verify", map("mfa_token", a.text("/mfa_token"), "code", code()))).is(200); } else a.is(200);
            return this;
        }

        String code() { return com.aegisone.authentication.TotpAccess.code(secret); }

        /** A code works once, so wait until the server would accept a new one. Tests move the stored step back instead of waiting. */
        void sleepToNextCode() { Stack.sql("UPDATE users SET mfa_last_step = NULL WHERE email = '" + email + "'"); }

        Browser mfa() {
            secret = post("/me/mfa/setup", map("current_password", PASSWORD)).is(200).text("/secret");
            post("/me/mfa/enable", map("code", code())).is(200);
            return signIn();
        }
    }

    static Map<String, Object> map(Object... pairs) {
        var m = new LinkedHashMap<String, Object>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    static String mailLink(String to) {
        for (int i = 0; i < 200; i++) {
            var mails = Stack.MAILS.stream().filter(m -> to.equals(m.to())).toList();
            if (!mails.isEmpty()) {
                Stack.MAILS.remove(mails.getLast());
                var m = Pattern.compile("token=(\\S+)").matcher(mails.getLast().text().replace("=\n", "").replace("=3D", "="));
                return m.find() ? m.group(1) : mails.getLast().text();
            }
            try { Thread.sleep(25); } catch (InterruptedException e) { throw new IllegalStateException(e); }
        }
        throw new AssertionError("no mail for " + to);
    }

    /** Signs up through the real pages: form, mail link, sign-in, two-step setup. */
    Browser owner(String organization) {
        var b = new Browser();
        b.email = "owner" + NUMBER.incrementAndGet() + "@example.com";
        b.post("/auth/register", map("email", b.email, "full_name", "Owner of " + organization, "password", PASSWORD, "organization_name", organization)).is(202);
        b.post("/auth/verify-email", map("token", mailLink(b.email))).is(204);
        return b.signIn().mfa();
    }

    /** Invites someone with a role, through the real mail link. */
    Browser member(Browser owner, String role) {
        var b = new Browser();
        b.email = role.toLowerCase().replace('_', '-') + NUMBER.incrementAndGet() + "@example.com";
        owner.post("/organization/invitations", map("email", b.email, "role", role)).is(201);
        b.post("/auth/invitations/accept", map("token", mailLink(b.email), "full_name", "Test " + role, "password", PASSWORD)).is(204);
        b.signIn();
        return role.equals("SECURITY_ADMIN") || role.equals("OWNER") ? b.mfa() : b;
    }
}
