package com.aegisone.platform;

import java.util.UUID;
import java.util.function.Supplier;

/**
 * The organization and person that the current thread works for. TenantTransactionManager hands both to
 * PostgreSQL at the start of every transaction. Only this package and background jobs may set them.
 */
public record Tenant(UUID organizationId, UUID userId) {
    private static final ThreadLocal<Tenant> CURRENT = new ThreadLocal<>();

    static Tenant current() { return CURRENT.get(); }

    public static <T> T as(UUID organizationId, UUID userId, Supplier<T> work) {
        var before = CURRENT.get();
        CURRENT.set(new Tenant(organizationId, userId));
        try {
            return work.get();
        } finally {
            if (before == null) CURRENT.remove(); else CURRENT.set(before);
        }
    }

    public static void run(UUID organizationId, Runnable work) { as(organizationId, null, () -> { work.run(); return null; }); }
}
