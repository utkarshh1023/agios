package com.aegisone.platform;

import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.UUID;

/** Who sent the current request, read from the database for this request. */
public record Caller(UUID userId, String name, String email, UUID organizationId, String role, List<String> permissions, UUID sessionId, String ip, boolean mfaMissing) {
    public static final List<String> ROLES = List.of("VIEWER", "ANALYST", "SECURITY_ADMIN", "OWNER"); // least to most

    public static Caller currentOrNull() {
        var a = SecurityContextHolder.getContext().getAuthentication();
        return a != null && a.getPrincipal() instanceof Caller c ? c : null;
    }

    public static Caller current() {
        var c = currentOrNull();
        if (c == null) throw ApiException.unauthorized("Sign in to continue.");
        return c;
    }

    public boolean can(String permission) { return permissions.contains(permission); }
    public static int rank(String role) { return ROLES.indexOf(role); }
}
