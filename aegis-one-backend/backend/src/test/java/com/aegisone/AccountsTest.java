package com.aegisone;

import org.junit.jupiter.api.Test;

import java.net.HttpCookie;
import java.net.URI;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AccountsTest extends ApiTest {
    @Test
    void signUpNeedsTheMailLinkAndTwoStepSetup() {
        var b = new Browser();
        b.email = "anna@signup.example";
        b.post("/auth/register", map("email", "Anna@Signup.example", "full_name", "Anna", "password", PASSWORD, "organization_name", "Anna's Bakery & Co")).is(202);
        assertEquals("email_not_confirmed", b.login(PASSWORD).is(401).text("/code"));
        var link = mailLink(b.email);
        b.post("/auth/verify-email", map("token", link)).is(204);
        b.post("/auth/verify-email", map("token", link)).is(400); // works once
        var session = b.login(PASSWORD).is(200);
        assertTrue(session.body().at("/mfa_setup_required").asBoolean());
        assertEquals(0, session.body().at("/permissions").size());
        assertEquals("mfa_setup_required", b.get("/organization").is(403).text("/code"));
        b.mfa();
        assertEquals("Anna's Bakery & Co", b.get("/organization").is(200).text("/name"));
        assertEquals("OWNER", b.session.at("/role").asString());
        assertTrue(b.get("/organization").text("/slug").matches("anna-s-bakery-co-[0-9a-f]{6}"));
    }

    @Test
    void registrationDoesNotRevealWhoHasAnAccount() {
        var b = owner("Known");
        var again = new Browser().post("/auth/register", map("email", b.email, "full_name", "X", "password", "another password 12", "organization_name", "Y")).is(202);
        assertTrue(again.raw().body().isEmpty());
        assertTrue(mailLink(b.email).contains("already have"));
        b.token = null;
        b.signIn(); // the old password still works
        assertEquals(new Browser().post("/auth/login", map("email", "nobody@nowhere.example", "password", "x")).is(401).text("/detail"), new Browser().post("/auth/login", map("email", b.email, "password", "x")).is(401).text("/detail"));
    }

    @Test
    void weakPasswordsAndUnknownFieldsAreRefused() {
        for (var p : new String[]{"short", "aaaaaaaaaaaaaaa", "my-steven-password"}) new Browser().post("/auth/register", map("email", "steven@x.example", "full_name", "S", "password", p, "organization_name", "O")).is(400);
        new Browser().post("/auth/login", "{\"email\":\"a@b.c\",\"password\":\"x\",\"is_platform_admin\":true}").is(400);
        new Browser().post("/auth/login", "not json").is(400);
    }

    @Test
    void fiveWrongPasswordsLockTheAccount() {
        var b = owner("Locked");
        b.token = null;
        for (int i = 0; i < 5; i++) b.login("wrong password " + i).is(401);
        b.login(PASSWORD).is(401);
        Stack.sql("UPDATE users SET locked_until = now() - interval '1 second' WHERE email = '" + b.email + "'");
        b.signIn();
        var actions = StreamSupport.stream(b.get("/audit-logs?outcome=failure").is(200).body().at("/items").spliterator(), false).map(e -> e.at("/action").asString()).toList();
        assertEquals(5, actions.size());
        assertEquals("session.account_locked", actions.getFirst());
    }

    @Test
    void aCodeWorksOnceAndRecoveryCodesToo() {
        var b = owner("Codes");
        b.token = null;
        b.sleepToNextCode();
        var code = b.code();
        var first = b.login(PASSWORD).is(202).text("/mfa_token");
        b.post("/auth/mfa/verify", map("mfa_token", first, "code", code)).is(200);
        b.post("/auth/mfa/verify", map("mfa_token", first, "code", code)).is(401);
        b.post("/auth/mfa/verify", map("mfa_token", "x.y.z", "code", code)).is(401);
        Stack.sql("INSERT INTO mfa_recovery_codes SELECT id, encode(sha256('ABCDE-12345'), 'hex') FROM users WHERE email = '" + b.email + "'");
        b.post("/auth/mfa/verify", map("mfa_token", first, "code", "abcde-12345")).is(200);
        b.post("/auth/mfa/verify", map("mfa_token", first, "code", "abcde-12345")).is(401);
        // The token for the second step does not open anything else.
        b.token = first;
        b.get("/me").is(401);
    }

    @Test
    void aCopiedRefreshTokenEndsTheSession() {
        var b = owner("Copied");
        var stolen = b.cookie("aegis_refresh");
        b.refresh().is(200);
        assertNotEquals(stolen, b.cookie("aegis_refresh"));
        Stack.sql("UPDATE refresh_tokens SET used_at = used_at - interval '1 minute' WHERE used_at IS NOT NULL");
        var thief = new Browser();
        for (var c : new String[][]{{"aegis_refresh", stolen}, {"aegis_csrf", "x"}}) { var k = new HttpCookie(c[0], c[1]); k.setPath("/"); k.setVersion(0); thief.cookies.getCookieStore().add(URI.create("http://localhost"), k); }
        thief.refresh().is(401);
        b.refresh().is(401);
        b.get("/me").is(401); // the access token stops at once, not only after ten minutes
    }

    @Test
    void refreshNeedsTheMatchingHeader() {
        var b = owner("Csrf");
        b.call("POST", "/auth/refresh", null).is(403);
        b.call("POST", "/auth/refresh", null, "X-CSRF-Token", "guess").is(403);
        var cookies = String.join(" ", b.refresh().is(200).raw().headers().allValues("set-cookie"));
        assertTrue(cookies.contains("aegis_refresh=") && cookies.contains("HttpOnly") && cookies.contains("SameSite=Strict"));
    }

    @Test
    void signingOutWorksForThisAndOtherDevices() {
        var b = owner("Devices");
        var phone = new Browser();
        phone.email = b.email;
        phone.secret = b.secret;
        phone.signIn();
        var other = StreamSupport.stream(b.get("/me/sessions").is(200).body().spliterator(), false).filter(d -> !d.at("/current").asBoolean() ).map(d -> d.at("/id").asString()).toList();
        assertFalse(other.isEmpty());
        for (var id : other) b.delete("/me/sessions/" + id).is(204);
        phone.get("/me").is(401);
        b.call("POST", "/auth/logout", null, "X-CSRF-Token", b.cookie("aegis_csrf")).is(204);
        b.get("/me").is(401);
    }

    @Test
    void aPasswordResetEndsEverySessionAndKeepsTwoStep() {
        var b = owner("Reset");
        new Browser().post("/auth/forgot-password", map("email", "nobody@nowhere.example")).is(202);
        new Browser().post("/auth/forgot-password", map("email", b.email)).is(202);
        var link = mailLink(b.email);
        new Browser().post("/auth/reset-password", map("token", link, "password", "a brand new passphrase")).is(204);
        new Browser().post("/auth/reset-password", map("token", link, "password", "a brand new passphrase")).is(400);
        b.get("/me").is(401);
        b.token = null;
        b.login(PASSWORD).is(401);
        b.login("a brand new passphrase").is(202);
    }

    @Test
    void nobodyRisesAboveTheirRole() {
        var owner = owner("Roles");
        var admin = member(owner, "SECURITY_ADMIN");
        var analyst = member(owner, "ANALYST");
        var ownerId = owner.session.at("/user/id").asString();
        var analystId = analyst.session.at("/user/id").asString();
        admin.patch("/organization/members/" + analystId, map("role", "OWNER")).is(403);
        admin.patch("/organization/members/" + ownerId, map("status", "suspended")).is(403);
        admin.post("/organization/invitations", map("email", "x@x.example", "role", "OWNER")).is(403);
        analyst.patch("/organization/members/" + analystId, map("role", "SECURITY_ADMIN")).is(403);
        owner.patch("/organization/members/" + ownerId, map("role", "VIEWER")).is(409);
        owner.delete("/organization/members/" + ownerId).is(409);
        admin.patch("/organization/members/" + analystId, map("role", "VIEWER")).is(200);
        assertEquals("VIEWER", Stack.query("SELECT role_code FROM organization_members WHERE user_id = '" + analystId + "'"));
        analyst.post("/organization/invitations", map("email", "x@x.example", "role", "VIEWER")).is(403);
        owner.patch("/organization/members/" + analystId, map("status", "suspended")).is(200);
        analyst.get("/organization").is(401); // at once
    }

    @Test
    void invitationsAreForOnePersonAndOneUse() {
        var a = owner("Inviter");
        var b = owner("Invited");
        a.post("/organization/invitations", map("email", b.email, "role", "ANALYST")).is(201);
        a.post("/organization/invitations", map("email", b.email, "role", "ANALYST")).is(409);
        var link = mailLink(b.email);
        assertEquals("sign_in_first", new Browser().post("/auth/invitations/accept", map("token", link)).is(409).text("/code"));
        a.post("/auth/invitations/accept", map("token", link)).is(409);
        b.post("/auth/invitations/accept", map("token", link)).is(204);
        b.post("/auth/invitations/accept", map("token", link)).is(400);
        assertEquals(2, b.get("/me").is(200).body().at("/organizations").size());
        var other = StreamSupport.stream(b.get("/me").body().at("/organizations").spliterator(), false).filter(o -> o.at("/name").asString().equals("Inviter")).findFirst().orElseThrow().at("/id").asString();
        assertEquals("ANALYST", b.accept(b.post("/auth/switch-organization", map("organization_id", other))).is(200).text("/role"));
        b.get("/audit-logs").is(403);
    }

    @Test
    void organizationsCannotSeeEachOther() {
        var a = owner("First");
        var b = owner("Second");
        var id = a.session.at("/user/id").asString();
        b.patch("/organization/members/" + id, map("role", "VIEWER")).is(404);
        b.delete("/organization/members/" + id).is(404);
        assertEquals(1, b.get("/organization/members").is(200).body().at("/items").size());
        b.post("/auth/switch-organization", map("organization_id", a.session.at("/organization/id").asString())).is(404);
        assertFalse(b.get("/audit-logs?limit=200").raw().body().contains("First"));
    }

    @Test
    void theAuditTrailNoticesTampering() {
        var b = owner("Audit");
        b.patch("/organization", map("name", "Audit Ltd")).is(200);
        var viewer = member(b, "VIEWER");
        viewer.patch("/organization", map("name", "Mine")).is(403);
        var items = b.get("/audit-logs?q=patch").is(200).body().at("/items");
        assertEquals("denied", items.at("/0/outcome").asString());
        assertTrue(b.post("/audit-logs/verify", null).is(200).body().at("/intact").asBoolean());
        var organization = b.session.at("/organization/id").asString();
        Stack.sql("UPDATE audit_logs SET actor_label = 'Someone else' WHERE organization_id = '" + organization + "' AND action = 'organization.renamed'");
        assertFalse(b.post("/audit-logs/verify", null).is(200).body().at("/intact").asBoolean());
    }

    @Test
    void everyEndpointIsClosedWithoutAToken() {
        for (var path : new String[]{"/me", "/organization", "/audit-logs", "/assets", "/does-not-exist"}) assertEquals("unauthorized", new Browser().get(path).is(401).text("/code"));
        var forged = new Browser();
        forged.token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIiwidHlwIjoiYWNjZXNzIn0.";
        forged.get("/me").is(401);
    }
}
