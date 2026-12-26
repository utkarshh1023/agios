package com.aegisone.platform;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

/** Loads the caller. Membership, role and session are read each time, so a removal or sign-out works at once. */
@Service
public class Callers {
    private final Db db;
    private final Settings settings;

    Callers(Db db, Settings settings) { this.db = db; this.settings = settings; }

    @Transactional(readOnly = true)
    public Caller load(UUID user, UUID organization, UUID session, String ip) {
        var row = db.find("""
            SELECT u.full_name, u.email, u.mfa_enabled, m.role_code FROM users u
            LEFT JOIN organization_members m ON m.user_id = u.id AND m.organization_id = :org AND m.status = 'active'
              AND EXISTS (SELECT 1 FROM organizations o WHERE o.id = m.organization_id AND o.status = 'active')
            WHERE u.id = :user AND u.status = 'active'
              AND EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.family_id = :session AND t.user_id = u.id AND t.revoked_at IS NULL AND t.expires_at > now())""",
            "user", user, "org", organization, "session", session).orElse(null);
        if (row == null || organization != null && row.get("role_code") == null) return null;
        var role = row.text("role_code");
        boolean missing = settings.requireAdminMfa() && !row.is("mfa_enabled") && role != null && Caller.rank(role) >= 2;
        List<String> permissions = role == null || missing ? List.of() : db.values(String.class, "SELECT permission_code FROM role_permissions WHERE role_code = :r", "r", role);
        return new Caller(user, row.text("full_name"), row.text("email"), organization, role, permissions, session, ip, missing);
    }
}
