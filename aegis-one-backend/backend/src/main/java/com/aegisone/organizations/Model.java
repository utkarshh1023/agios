package com.aegisone.organizations;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;

import java.io.Serializable;
import java.time.Instant;
import java.util.UUID;

/** The tables behind accounts and organizations. */
public final class Model {
    private Model() {}

    @Entity(name = "User")
    @Table(name = "users")
    public static class User {
        @Id public UUID id = UUID.randomUUID();
        public String email;
        public String fullName;
        public String passwordHash;
        public Instant emailVerifiedAt;
        public String status = "active";
        public int failedLogins;
        public Instant lockedUntil;
        public boolean mfaEnabled;
        public String mfaSecret; // encrypted
        public Long mfaLastStep;
        @Column(updatable = false) public Instant createdAt = Instant.now();
        public Instant lastLoginAt;
    }

    @Entity(name = "Organization")
    @Table(name = "organizations")
    public static class Organization {
        @Id public UUID id = UUID.randomUUID();
        public String name;
        public String slug;
        @Column(name = "is_demo", updatable = false) public boolean demo;
        public String status = "active";
        @Column(updatable = false) public Instant createdAt = Instant.now();
    }

    public record MemberId(UUID organizationId, UUID userId) implements Serializable {}

    @Entity(name = "Member")
    @Table(name = "organization_members")
    @IdClass(MemberId.class)
    public static class Member {
        @Id public UUID organizationId;
        @Id public UUID userId;
        public String roleCode;
        public String status = "active";
        @Column(updatable = false) public Instant joinedAt = Instant.now();
    }

    @Entity(name = "Invitation")
    @Table(name = "organization_invitations")
    public static class Invitation {
        @Id public UUID id = UUID.randomUUID();
        public UUID organizationId;
        public String email;
        public String roleCode;
        public String tokenHash;
        public UUID invitedBy;
        public Instant expiresAt;
        public Instant acceptedAt;
        @Column(updatable = false) public Instant createdAt = Instant.now();
    }

    @Entity(name = "RefreshToken")
    @Table(name = "refresh_tokens")
    public static class RefreshToken {
        @Id public UUID id = UUID.randomUUID();
        public UUID familyId;
        public UUID userId;
        public UUID organizationId;
        public String tokenHash;
        @Column(updatable = false) public Instant issuedAt = Instant.now();
        public Instant expiresAt;
        public Instant usedAt;
        public Instant revokedAt;
        @org.hibernate.annotations.ColumnTransformer(read = "host(ip)") public String ip;
        public String userAgent;
    }
}
