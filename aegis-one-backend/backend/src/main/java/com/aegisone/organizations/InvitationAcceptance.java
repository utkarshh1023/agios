package com.aegisone.organizations;

import com.aegisone.organizations.Model.User;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Caller;
import com.aegisone.platform.Jobs;
import com.aegisone.platform.Tenant;
import org.springframework.stereotype.Service;

import java.util.function.Function;

/** Joins an organization through an invitation link, with a new account or an existing one. */
@Service
public class InvitationAcceptance {
    private final OrganizationService organizations;
    private final Jobs tx;

    InvitationAcceptance(OrganizationService organizations, Jobs tx) { this.organizations = organizations; this.tx = tx; }

    public void accept(String token, Function<String, User> find, Function<String, User> create) {
        var organization = OrganizationService.organizationOf(token);
        Tenant.as(organization, null, () -> tx.transaction(() -> {
            var invitation = organizations.open(token);
            var user = find.apply(invitation.email);
            if (user != null) {
                // Whoever holds the link could otherwise add an existing person to an organization without their consent.
                var c = Caller.currentOrNull();
                if (c == null || !c.userId().equals(user.id)) throw new ApiException(409, "sign_in_first", "You already have an account. Sign in as " + invitation.email + " and open the link again.");
            } else user = create.apply(invitation.email);
            organizations.accept(invitation, user.id, user.fullName);
            return null;
        }));
    }
}
