package com.aegisone.authentication;

import com.aegisone.audit.Audit;
import com.aegisone.organizations.InvitationAcceptance;
import com.aegisone.organizations.Model.Organization;
import com.aegisone.organizations.Model.RefreshToken;
import com.aegisone.organizations.Model.User;
import com.aegisone.organizations.OrganizationService;
import com.aegisone.organizations.Repositories.Organizations;
import com.aegisone.organizations.Repositories.RefreshTokens;
import com.aegisone.organizations.Repositories.Users;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Callers;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Mailer;
import com.aegisone.platform.Redis;
import com.aegisone.platform.Settings;
import com.aegisone.platform.Tenant;
import com.aegisone.platform.Tokens;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Sign-up, sign-in and sessions. Each method opens its own transactions through Jobs, because the
 * organization is known only partway through and must be set before the transaction starts.
 */
@Service
public class AuthService {
    static final Duration SESSION = Duration.ofDays(7), LOCK = Duration.ofMinutes(15), GRACE = Duration.ofSeconds(10);
    static final int MAX_FAILURES = 5;
    private static final String WRONG = "The email or password is not right, or the account is locked for a while.";

    /** What the browser gets: the body, and the refresh token for its cookie. */
    record Opened(Map<String, Object> body, String refreshToken) {}

    private final Users users;
    private final Organizations organizations;
    private final RefreshTokens sessions;
    private final OrganizationService organizationService;
    private final InvitationAcceptance acceptance;
    private final PasswordEncoder passwords;
    private final Tokens tokens;
    private final Callers callers;
    private final Crypto crypto;
    private final Redis redis;
    private final Mailer mailer;
    private final Audit audit;
    private final Settings settings;
    private final Jobs tx;
    private final Db db;
    private final String dummy;

    AuthService(Users users, Organizations organizations, RefreshTokens sessions, OrganizationService organizationService, InvitationAcceptance acceptance, PasswordEncoder passwords, Tokens tokens,
                Callers callers, Crypto crypto, Redis redis, Mailer mailer, Audit audit, Settings settings, Jobs tx, Db db) {
        this.users = users; this.organizations = organizations; this.sessions = sessions; this.organizationService = organizationService; this.acceptance = acceptance; this.passwords = passwords; this.tokens = tokens;
        this.callers = callers; this.crypto = crypto; this.redis = redis; this.mailer = mailer; this.audit = audit; this.settings = settings; this.tx = tx; this.db = db;
        this.dummy = passwords.encode(Crypto.token()); // checked for unknown addresses, so they take as long as known ones
    }

    private void limit(String what, String who) {
        if (!redis.within(what + ":" + who, settings.loginLimit())) throw ApiException.busy("Too many attempts. Wait a minute.");
    }

    static void acceptable(String password, String email) {
        var name = email.substring(0, Math.max(0, email.indexOf('@'))).toLowerCase();
        if (password.length() < 12) throw ApiException.invalid("Use at least 12 characters for the password.");
        if (password.chars().distinct().count() < 5) throw ApiException.invalid("This password is too easy to guess.");
        if (name.length() >= 4 && password.toLowerCase().contains(name)) throw ApiException.invalid("Do not use your email name in the password.");
    }

    private String link(UUID user, String purpose, Duration life) {
        var token = Crypto.token();
        db.change("DELETE FROM user_tokens WHERE user_id = :u AND purpose = :p", "u", user, "p", purpose); // only the newest link works
        db.change("INSERT INTO user_tokens (token_hash, user_id, purpose, expires_at) VALUES (:h, :u, :p, :e)", "h", Crypto.sha256(token), "u", user, "p", purpose, "e", Instant.now().plus(life));
        return token;
    }

    private UUID redeem(String token, String purpose) {
        return db.find("UPDATE user_tokens SET used_at = now() WHERE token_hash = :h AND purpose = :p AND used_at IS NULL AND expires_at > now() RETURNING user_id", "h", Crypto.sha256(token), "p", purpose)
            .map(r -> r.id("user_id")).orElseThrow(() -> ApiException.invalid("This link is not valid any more. Ask for a new one."));
    }

    User newUser(String email, String name, String password, boolean verified) {
        var u = new User();
        u.email = email;
        u.fullName = name.strip();
        u.passwordHash = passwords.encode(password);
        if (verified) u.emailVerifiedAt = Instant.now();
        return users.saveAndFlush(u);
    }

    void register(String email, String name, String password, String organization, String ip) {
        limit("register", ip);
        acceptable(password, email);
        var known = tx.transaction(() -> users.findByEmail(email).orElse(null));
        if (known != null) {
            passwords.matches(password, dummy); // the same work as for a new account
            if (known.emailVerifiedAt == null) mailer.link(email, "Confirm your email for AEGIS ONE", "Open this link within 24 hours:", "/verify-email", tx.transaction(() -> link(known.id, "verify_email", Duration.ofHours(24))));
            else mailer.send(email, "You already have an AEGIS ONE account", "Someone tried to create an account with this address. You already have one: " + settings.publicUrl() + "/login\n\nAEGIS ONE");
            return;
        }
        var id = UUID.randomUUID();
        Tenant.as(id, null, () -> tx.transaction(() -> {
            var u = newUser(email, name, password, false);
            organizationService.create(id, organization, u.id);
            mailer.link(email, "Confirm your email for AEGIS ONE", "Welcome. Open this link within 24 hours:", "/verify-email", link(u.id, "verify_email", Duration.ofHours(24)));
            return null;
        }));
    }

    void verifyEmail(String token) {
        tx.transaction(() -> { users.findById(redeem(token, "verify_email")).orElseThrow().emailVerifiedAt = Instant.now(); return null; });
    }

    /** Records a sign-in event in each organization of the person, since each one has its own audit trail. */
    private void note(User u, String action, String outcome, String ip) {
        for (var o : Tenant.as(null, u.id, () -> tx.transaction(() -> organizations.of(u.id)))) Tenant.as(o.id, u.id, () -> tx.transaction(() -> { audit.log(u.id, u.fullName, action, outcome, ip); return null; }));
    }

    /** Counts a wrong password or code. Five in a row lock the account for 15 minutes. */
    private void failed(UUID id, String ip) {
        var u = tx.transaction(() -> {
            var x = users.lock(id).orElseThrow();
            if (++x.failedLogins >= MAX_FAILURES) { x.lockedUntil = Instant.now().plus(LOCK); x.failedLogins = 0; }
            return x;
        });
        note(u, u.lockedUntil != null && u.lockedUntil.isAfter(Instant.now()) ? "session.account_locked" : "session.sign_in", "failure", ip);
    }

    private static boolean locked(User u) { return u.lockedUntil != null && u.lockedUntil.isAfter(Instant.now()); }

    Object login(String email, String password, String ip, String agent) {
        limit("login-address", ip);
        limit("login-account", Crypto.sha256(email));
        var u = tx.transaction(() -> users.findByEmail(email).orElse(null));
        boolean right = passwords.matches(password, u == null ? dummy : u.passwordHash);
        if (u == null || !u.status.equals("active") || locked(u)) throw ApiException.unauthorized(WRONG);
        if (!right) { failed(u.id, ip); throw ApiException.unauthorized(WRONG); }
        if (u.emailVerifiedAt == null) throw new ApiException(401, "email_not_confirmed", "Confirm your email first. The link is in your mailbox. To get a new one, register again with the same address.");
        if (u.mfaEnabled) return Map.of("mfa_token", tokens.mfa(u.id), "expires_in", Tokens.MFA.toSeconds());
        return open(u.id, null, ip, agent);
    }

    Opened verifyMfa(String mfaToken, String code, String ip, String agent) {
        limit("mfa", ip);
        var claims = tokens.read(mfaToken, "mfa");
        if (claims == null) throw ApiException.unauthorized("This took too long. Sign in again.");
        var id = UUID.fromString(claims.getSubject());
        if (!checkCode(id, code)) { failed(id, ip); throw ApiException.unauthorized("This code is not right."); }
        return open(id, null, ip, agent);
    }

    /** Checks a fresh code, or an unused recovery code. Each works once. */
    public boolean checkCode(UUID user, String code) {
        if (!redis.within("code:" + user, 10)) throw ApiException.busy("Too many codes. Wait a minute."); // six digits must not be guessed
        return tx.transaction(() -> {
            var u = users.lock(user).orElseThrow();
            if (!u.mfaEnabled || locked(u)) return false;
            var step = Totp.match(crypto.decrypt(u.mfaSecret), code, u.mfaLastStep);
            if (step != null) { u.mfaLastStep = step; return true; }
            return db.change("UPDATE mfa_recovery_codes SET used_at = now() WHERE user_id = :u AND code_hash = :h AND used_at IS NULL", "u", user, "h", Crypto.sha256(code.strip().toUpperCase())) == 1;
        });
    }

    private Opened open(UUID user, UUID wanted, String ip, String agent) {
        var mine = Tenant.as(null, user, () -> tx.transaction(() -> { var u = users.lock(user).orElseThrow(); u.failedLogins = 0; u.lockedUntil = null; u.lastLoginAt = Instant.now(); return organizations.of(user); }));
        var organization = mine.stream().filter(o -> o.id.equals(wanted)).findFirst().or(() -> mine.stream().findFirst()).orElse(null);
        var id = organization == null ? null : organization.id;
        return Tenant.as(id, user, () -> {
            var refresh = tx.transaction(() -> {
                if (organization != null) audit.log(user, users.findById(user).orElseThrow().fullName, "session.started", "success", ip);
                return issue(UUID.randomUUID(), user, id, Instant.now().plus(SESSION), ip, agent);
            });
            return answer(refresh, user, id, mine, ip);
        });
    }

    private record Issued(UUID family, String token) {}

    private Issued issue(UUID family, UUID user, UUID organization, Instant expires, String ip, String agent) {
        var token = Crypto.token();
        var t = new RefreshToken();
        t.familyId = family;
        t.userId = user;
        t.organizationId = organization;
        t.tokenHash = Crypto.sha256(token);
        t.expiresAt = expires;
        t.ip = ip;
        t.userAgent = agent == null ? null : agent.substring(0, Math.min(300, agent.length()));
        sessions.saveAndFlush(t);
        return new Issued(family, token);
    }

    private Opened answer(Issued issued, UUID user, UUID organization, List<Organization> mine, String ip) {
        var c = Objects.requireNonNull(callers.load(user, organization, issued.family(), ip));
        var body = new java.util.LinkedHashMap<String, Object>();
        body.put("access_token", tokens.access(user, organization, issued.family()));
        body.put("expires_in", Tokens.ACCESS.toSeconds());
        body.put("user", tx.transaction(() -> view(users.findById(user).orElseThrow())));
        body.put("organization", mine.stream().filter(o -> o.id.equals(organization)).findFirst().map(OrganizationService.View::of).orElse(null));
        body.put("role", c.role());
        body.put("permissions", c.permissions());
        body.put("organizations", mine.stream().map(OrganizationService.View::of).toList());
        body.put("mfa_setup_required", c.mfaMissing());
        return new Opened(body, issued.token());
    }

    static Map<String, Object> view(User u) {
        var m = new java.util.LinkedHashMap<String, Object>();
        m.put("id", u.id); m.put("email", u.email); m.put("full_name", u.fullName); m.put("mfa_enabled", u.mfaEnabled); m.put("last_login_at", u.lastLoginAt);
        return m;
    }

    /** Swaps a refresh token for a new one. A token that comes back after use was copied, so its whole session ends. */
    Opened refresh(String token, String ip, String agent) {
        record Step(RefreshToken old, Issued next, boolean stolen) {}
        var step = tx.transaction(() -> {
            var old = sessions.findByTokenHash(Crypto.sha256(token)).orElseThrow(() -> ApiException.unauthorized("Sign in again."));
            if (old.revokedAt != null || old.expiresAt.isBefore(Instant.now())) throw ApiException.unauthorized("Sign in again.");
            if (old.usedAt != null) {
                if (old.usedAt.isAfter(Instant.now().minus(GRACE))) throw ApiException.conflict("Another tab has just refreshed this session.");
                sessions.revokeFamily(old.familyId);
                return new Step(old, null, true);
            }
            old.usedAt = Instant.now();
            return new Step(old, issue(old.familyId, old.userId, old.organizationId, old.expiresAt, ip, agent), false);
        });
        var user = step.old().userId;
        if (step.stolen()) {
            note(tx.transaction(() -> users.findById(user).orElseThrow()), "session.copied_token_refused", "denied", ip);
            throw ApiException.unauthorized("Sign in again.");
        }
        var organization = step.old().organizationId;
        var mine = Tenant.as(null, user, () -> tx.transaction(() -> organizations.of(user)));
        if (organization != null && mine.stream().noneMatch(o -> o.id.equals(organization))) throw ApiException.unauthorized("Sign in again.");
        return Tenant.as(organization, user, () -> answer(step.next(), user, organization, mine, ip));
    }

    void logout(String token) {
        tx.transaction(() -> { sessions.findByTokenHash(Crypto.sha256(token)).ifPresent(t -> sessions.revokeFamily(t.familyId)); return null; });
    }

    Opened switchTo(UUID organization, String ip, String agent) {
        var c = Caller.current();
        var allowed = Tenant.as(null, c.userId(), () -> tx.transaction(() -> organizations.of(c.userId()))).stream().anyMatch(o -> o.id.equals(organization));
        if (!allowed) throw ApiException.missing("Organization");
        tx.transaction(() -> { sessions.revokeFamily(c.sessionId()); return null; });
        return open(c.userId(), organization, ip, agent);
    }

    void forgot(String email, String ip) {
        limit("forgot", ip);
        tx.transaction(() -> {
            users.findByEmail(email).filter(u -> u.status.equals("active")).ifPresent(u -> mailer.link(email, "Reset your AEGIS ONE password", "Open this link within one hour to choose a new password:", "/reset-password", link(u.id, "reset_password", Duration.ofHours(1))));
            return null;
        });
    }

    void reset(String token, String password) {
        var u = tx.transaction(() -> {
            var x = users.findById(redeem(token, "reset_password")).orElseThrow();
            acceptable(password, x.email);
            x.passwordHash = passwords.encode(password);
            x.failedLogins = 0;
            x.lockedUntil = null;
            if (x.emailVerifiedAt == null) x.emailVerifiedAt = Instant.now(); // the link proves the address
            users.flush();
            sessions.revokeUser(x.id, null);
            return x;
        });
        note(u, "account.password_reset", "success", null);
    }

    private void confirm(User u, String password) {
        if (!passwords.matches(password, u.passwordHash)) throw ApiException.invalid("The current password is not right.");
    }

    void changePassword(String current, String next) {
        limit("password", Caller.current().userId().toString());
        var c = Caller.current();
        tx.transaction(() -> {
            var u = users.lock(c.userId()).orElseThrow();
            confirm(u, current);
            acceptable(next, u.email);
            u.passwordHash = passwords.encode(next);
            users.flush();
            sessions.revokeUser(u.id, c.sessionId());
            if (c.organizationId() != null) audit.log("account.password_changed", null);
            return null;
        });
    }

    Map<String, String> setupMfa(String password) {
        limit("password", Caller.current().userId().toString());
        return tx.transaction(() -> {
            var u = users.lock(Caller.current().userId()).orElseThrow();
            if (u.mfaEnabled) throw ApiException.conflict("Two-step sign-in is already on.");
            confirm(u, password);
            var secret = Totp.secret();
            u.mfaSecret = crypto.encrypt(secret);
            var label = java.net.URLEncoder.encode("AEGIS ONE:" + u.email, java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20");
            return Map.of("secret", secret, "otpauth_uri", "otpauth://totp/" + label + "?secret=" + secret + "&issuer=AEGIS%20ONE");
        });
    }

    Map<String, Object> enableMfa(String code) {
        limit("mfa", Caller.current().userId().toString());
        return tx.transaction(() -> {
            var u = users.lock(Caller.current().userId()).orElseThrow();
            if (u.mfaEnabled || u.mfaSecret == null) throw ApiException.conflict("Start the setup first.");
            var step = Totp.match(crypto.decrypt(u.mfaSecret), code, null);
            if (step == null) throw ApiException.invalid("This code is not right. Check the clock of your phone.");
            u.mfaEnabled = true;
            u.mfaLastStep = step;
            users.flush();
            db.change("DELETE FROM mfa_recovery_codes WHERE user_id = :u", "u", u.id);
            var codes = new ArrayList<String>();
            for (int i = 0; i < 10; i++) {
                var raw = Crypto.sha256(Crypto.bytes(16)).substring(0, 10).toUpperCase();
                codes.add(raw.substring(0, 5) + "-" + raw.substring(5));
                db.change("INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (:u, :h)", "u", u.id, "h", Crypto.sha256(codes.getLast()));
            }
            if (Caller.current().organizationId() != null) audit.log("account.two_step_on", null);
            return Map.of("recovery_codes", codes);
        });
    }

    void disableMfa(String password, String code) {
        var c = Caller.current();
        if (settings.requireAdminMfa() && c.role() != null && Caller.rank(c.role()) >= 2) throw ApiException.forbidden("Your role requires two-step sign-in.");
        if (!checkCode(c.userId(), code)) throw ApiException.invalid("This code is not right.");
        tx.transaction(() -> {
            var u = users.lock(c.userId()).orElseThrow();
            confirm(u, password);
            u.mfaEnabled = false;
            u.mfaSecret = null;
            if (c.organizationId() != null) audit.log("account.two_step_off", null);
            return null;
        });
    }

    Map<String, Object> me() {
        var c = Caller.current();
        return Tenant.as(null, c.userId(), () -> tx.transaction(() -> Map.of("user", view(users.findById(c.userId()).orElseThrow()), "organizations", organizations.of(c.userId()).stream().map(OrganizationService.View::of).toList())));
    }

    List<Db.Row> devices() {
        var c = Caller.current();
        return tx.transaction(() -> db.list("""
            SELECT family_id AS id, family_id = :me AS current, min(issued_at) AS issued_at, (array_agg(host(ip) ORDER BY issued_at DESC))[1] AS ip, (array_agg(user_agent ORDER BY issued_at DESC))[1] AS user_agent
            FROM refresh_tokens WHERE user_id = :u GROUP BY family_id HAVING bool_and(revoked_at IS NULL) AND max(expires_at) > now() ORDER BY max(issued_at) DESC""", "u", c.userId(), "me", c.sessionId()));
    }

    void endDevice(UUID session) {
        tx.transaction(() -> {
            if (db.change("UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = :f AND user_id = :u AND revoked_at IS NULL", "f", session, "u", Caller.current().userId()) == 0) throw ApiException.missing("Session");
            return null;
        });
    }

    void acceptInvitation(String token, String name, String password, String ip) {
        limit("invitation", ip);
        acceptance.accept(token, (email) -> tx.transaction(() -> users.findByEmail(email).orElse(null)), (email) -> {
            if (name == null || name.isBlank()) throw ApiException.invalid("Your name is required.");
            acceptable(password == null ? "" : password, email);
            return newUser(email, name, password, true); // the link was sent to this address
        });
    }
}
