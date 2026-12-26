package com.aegisone.platform;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/** Short-lived signed tokens. "access" opens the API; "mfa" only proves that the password was right. */
@Component
public class Tokens {
    public static final Duration ACCESS = Duration.ofMinutes(10), MFA = Duration.ofMinutes(5);
    private final SecretKey key;

    Tokens(Settings settings) { key = Keys.hmacShaKeyFor(settings.jwtSecret().getBytes(StandardCharsets.UTF_8)); }

    public String access(UUID user, UUID organization, UUID session) {
        var token = Jwts.builder().issuer("aegis-one").subject(user.toString()).claim("typ", "access").claim("sid", session.toString());
        if (organization != null) token.claim("org", organization.toString());
        return token.issuedAt(new Date()).expiration(Date.from(Instant.now().plus(ACCESS))).signWith(key, Jwts.SIG.HS256).compact();
    }

    public String mfa(UUID user) {
        return Jwts.builder().issuer("aegis-one").subject(user.toString()).claim("typ", "mfa").id(UUID.randomUUID().toString()).expiration(Date.from(Instant.now().plus(MFA))).signWith(key, Jwts.SIG.HS256).compact();
    }

    /** The claims, or null when the token is forged, expired or of another kind. */
    public Claims read(String token, String type) {
        try {
            var claims = Jwts.parser().verifyWith(key).requireIssuer("aegis-one").build().parseSignedClaims(token).getPayload();
            return type.equals(claims.get("typ")) ? claims : null;
        } catch (JwtException | IllegalArgumentException e) {
            return null;
        }
    }
}
