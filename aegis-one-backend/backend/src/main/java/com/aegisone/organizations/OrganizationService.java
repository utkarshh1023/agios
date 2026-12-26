package com.aegisone.organizations;

import com.aegisone.audit.Audit;
import com.aegisone.organizations.Model.Invitation;
import com.aegisone.organizations.Model.Member;
import com.aegisone.organizations.Model.MemberId;
import com.aegisone.organizations.Model.Organization;
import com.aegisone.organizations.Repositories.Invitations;
import com.aegisone.organizations.Repositories.Members;
import com.aegisone.organizations.Repositories.Organizations;
import com.aegisone.organizations.Repositories.RefreshTokens;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Db;
import com.aegisone.platform.Mailer;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.text.Normalizer;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
@Transactional
public class OrganizationService {
    public record View(UUID id, String name, String slug, boolean isDemo) {
        public static View of(Organization o) { return new View(o.id, o.name, o.slug, o.demo); }
    }

    private final Organizations organizations;
    private final Members members;
    private final Invitations invitations;
    private final RefreshTokens sessions;
    private final Audit audit;
    private final Mailer mailer;
    private final Db db;

    OrganizationService(Organizations organizations, Members members, Invitations invitations, RefreshTokens sessions, Audit audit, Mailer mailer, Db db) {
        this.organizations = organizations; this.members = members; this.invitations = invitations; this.sessions = sessions; this.audit = audit; this.mailer = mailer; this.db = db;
    }

    /** Must run with the new id as the current organization: row-level security accepts the row only then. */
    public Organization create(UUID id, String name, UUID owner) {
        var o = new Organization();
        o.id = id;
        o.name = name.strip();
        var base = Normalizer.normalize(o.name, Normalizer.Form.NFKD).toLowerCase().replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
        o.slug = (base.isEmpty() ? "org" : base.substring(0, Math.min(40, base.length())).replaceAll("-+$", "")) + "-" + Crypto.sha256(id.toString()).substring(0, 6);
        organizations.saveAndFlush(o);
        var m = new Member();
        m.organizationId = id;
        m.userId = owner;
        m.roleCode = "OWNER";
        members.saveAndFlush(m);
        audit.log("organization.created", o.name);
        return o;
    }

    @Transactional(readOnly = true)
    public View current() { return View.of(organizations.findById(Caller.current().organizationId()).orElseThrow(() -> ApiException.missing("Organization"))); }

    public View rename(String name) {
        var o = organizations.findById(Caller.current().organizationId()).orElseThrow(() -> ApiException.missing("Organization"));
        o.name = name.strip();
        audit.log("organization.renamed", o.name);
        return View.of(o);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> members(Integer limit, String cursor) {
        return db.page("""
            SELECT jsonb_build_object('id', u.id, 'email', u.email, 'full_name', u.full_name, 'mfa_enabled', u.mfa_enabled, 'last_login_at', u.last_login_at) AS "user", m.role_code AS role, m.status, m.joined_at
            FROM organization_members m JOIN users u ON u.id = m.user_id WHERE m.organization_id = app.current_org()""", "\"user\" ->> 'full_name', \"user\" ->> 'id'", limit, cursor);
    }

    private Member member(UUID user) {
        var m = members.findById(new MemberId(Caller.current().organizationId(), user)).orElseThrow(() -> ApiException.missing("Member"));
        if (Caller.rank(m.roleCode) > Caller.rank(Caller.current().role())) throw ApiException.forbidden("You cannot change someone with a higher role than yours.");
        return m;
    }

    private void keepOneOwner(Member m) {
        if (m.roleCode.equals("OWNER") && m.status.equals("active") && members.owners(m.organizationId).size() == 1) throw ApiException.conflict("An organization needs at least one active owner.");
    }

    private static void grantable(String role) {
        if (Caller.rank(role) > Caller.rank(Caller.current().role())) throw ApiException.forbidden("You cannot give a role above your own.");
    }

    public void change(UUID user, String role, String status) {
        var m = member(user);
        if (role != null && !role.equals(m.roleCode)) {
            grantable(role);
            if (!role.equals("OWNER")) keepOneOwner(m);
            audit.log("member.role_changed", name(user), Map.of("from", m.roleCode, "to", role));
            m.roleCode = role;
        }
        if (status != null && !status.equals(m.status)) {
            if (status.equals("suspended")) { keepOneOwner(m); sessions.revokeMember(user, m.organizationId); m = member(user); }
            m.status = status;
            audit.log(status.equals("active") ? "member.reactivated" : "member.suspended", name(user));
        }
        members.save(m);
    }

    public void remove(UUID user) {
        var m = member(user);
        keepOneOwner(m);
        audit.log("member.removed", name(user));
        sessions.revokeMember(user, m.organizationId);
        members.deleteById(new MemberId(m.organizationId, user));
    }

    private String name(UUID user) { return db.value(String.class, "SELECT full_name FROM users WHERE id = :id", "id", user); }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> invitations() { return invitations.findByAcceptedAtIsNullOrderByCreatedAt().stream().map(OrganizationService::view).toList(); }

    private static Map<String, Object> view(Invitation i) { return Map.of("id", i.id, "email", i.email, "role", i.roleCode, "expires_at", i.expiresAt); }

    public Map<String, Object> invite(String email, String role) {
        grantable(role);
        var c = Caller.current();
        email = email.strip().toLowerCase();
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM organization_members m JOIN users u ON u.id = m.user_id WHERE m.organization_id = app.current_org() AND u.email = :e)", "e", email)) throw ApiException.conflict("This person is already a member.");
        db.change("DELETE FROM organization_invitations WHERE email = :e AND accepted_at IS NULL AND expires_at < now()", "e", email);
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM organization_invitations WHERE email = :e AND accepted_at IS NULL)", "e", email)) throw ApiException.conflict("This person is already invited.");
        var secret = c.organizationId() + "." + Crypto.token(); // names the organization, so the link can be looked up inside it
        var i = new Invitation();
        i.organizationId = c.organizationId();
        i.email = email;
        i.roleCode = role;
        i.tokenHash = Crypto.sha256(secret);
        i.invitedBy = c.userId();
        i.expiresAt = Instant.now().plus(Duration.ofDays(7));
        invitations.saveAndFlush(i);
        audit.log("member.invited", email, Map.of("role", role));
        mailer.link(email, "Join " + current().name() + " on AEGIS ONE", c.name() + " invited you to " + current().name() + ". Open this link within 7 days:", "/invitation", secret);
        return view(i);
    }

    public void cancelInvitation(UUID id) {
        var i = invitations.findById(id).filter(x -> x.acceptedAt == null).orElseThrow(() -> ApiException.missing("Invitation"));
        invitations.delete(i);
        audit.log("member.invitation_cancelled", i.email);
    }

    /** An open invitation for this link, read inside its organization. */
    static UUID organizationOf(String token) {
        try { return UUID.fromString(token.substring(0, Math.max(0, token.indexOf('.')))); } catch (IllegalArgumentException e) { throw ApiException.invalid("This invitation is not valid any more."); }
    }

    Invitation open(String token) {
        return invitations.findByTokenHash(Crypto.sha256(token)).filter(i -> i.acceptedAt == null && i.expiresAt.isAfter(Instant.now())).orElseThrow(() -> ApiException.invalid("This invitation is not valid any more."));
    }

    void accept(Invitation i, UUID user, String name) {
        var m = new Member();
        m.organizationId = i.organizationId;
        m.userId = user;
        m.roleCode = i.roleCode;
        if (members.existsById(new MemberId(i.organizationId, user))) throw ApiException.conflict("You are already a member.");
        members.saveAndFlush(m);
        i.acceptedAt = Instant.now();
        audit.log(user, name, "member.joined", "success", null);
    }
}
