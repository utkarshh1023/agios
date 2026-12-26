package com.aegisone.organizations;

import com.aegisone.organizations.Model.Invitation;
import com.aegisone.organizations.Model.Member;
import com.aegisone.organizations.Model.MemberId;
import com.aegisone.organizations.Model.Organization;
import com.aegisone.organizations.Model.RefreshToken;
import com.aegisone.organizations.Model.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Row-level security limits each of these to the current organization and person. */
public final class Repositories {
    private Repositories() {}

    public interface Users extends JpaRepository<User, UUID> {
        Optional<User> findByEmail(String email);

        /** Locked, so two sign-ins at once cannot both count from the same number or reuse one code. */
        @Lock(LockModeType.PESSIMISTIC_WRITE)
        @Query("SELECT u FROM User u WHERE u.id = :id")
        Optional<User> lock(UUID id);
    }

    public interface Organizations extends JpaRepository<Organization, UUID> {
        @Query("SELECT o FROM Organization o, Member m WHERE m.organizationId = o.id AND m.userId = :user AND m.status = 'active' AND o.status = 'active' ORDER BY o.name")
        List<Organization> of(UUID user);
    }

    public interface Members extends JpaRepository<Member, MemberId> {
        /** Locks the owners, so two owners cannot remove each other at the same moment. */
        @Lock(LockModeType.PESSIMISTIC_WRITE)
        @Query("SELECT m FROM Member m WHERE m.organizationId = :organization AND m.roleCode = 'OWNER' AND m.status = 'active'")
        List<Member> owners(UUID organization);
    }

    public interface Invitations extends JpaRepository<Invitation, UUID> {
        List<Invitation> findByAcceptedAtIsNullOrderByCreatedAt();
        Optional<Invitation> findByTokenHash(String hash);
    }

    public interface RefreshTokens extends JpaRepository<RefreshToken, UUID> {
        @Lock(LockModeType.PESSIMISTIC_WRITE)
        Optional<RefreshToken> findByTokenHash(String hash);

        @Modifying(flushAutomatically = true, clearAutomatically = true)
        @Query("UPDATE RefreshToken t SET t.revokedAt = CURRENT_TIMESTAMP WHERE t.familyId = :family AND t.revokedAt IS NULL")
        void revokeFamily(UUID family);

        @Modifying(flushAutomatically = true, clearAutomatically = true)
        @Query("UPDATE RefreshToken t SET t.revokedAt = CURRENT_TIMESTAMP WHERE t.userId = :user AND t.revokedAt IS NULL AND (:except IS NULL OR t.familyId <> :except)")
        void revokeUser(UUID user, UUID except);

        @Modifying(flushAutomatically = true, clearAutomatically = true)
        @Query("UPDATE RefreshToken t SET t.revokedAt = CURRENT_TIMESTAMP WHERE t.userId = :user AND t.organizationId = :organization AND t.revokedAt IS NULL")
        void revokeMember(UUID user, UUID organization);
    }
}
