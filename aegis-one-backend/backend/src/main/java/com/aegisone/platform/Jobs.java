package com.aegisone.platform;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

/** Runs background work, one organization and one transaction at a time. */
@Component
public class Jobs {
    private static final Logger log = LoggerFactory.getLogger(Jobs.class);
    private final Db db;
    private final TransactionTemplate transactions;
    private final Redis redis;
    private final Settings settings;

    Jobs(Db db, TransactionTemplate transactions, Redis redis, Settings settings) { this.db = db; this.transactions = transactions; this.redis = redis; this.settings = settings; }

    public boolean enabled() { return settings.jobs(); }

    /** True for one instance only during the given time, so several copies of Core do not repeat the work. */
    public boolean mine(String job, int seconds) { return enabled() && redis.call("SET", "aegis:job:" + job, "1", "NX", "EX", String.valueOf(seconds)) != null; }

    public List<UUID> organizations(String function) { return transactions.execute(t -> db.values(UUID.class, "SELECT * FROM app." + function + "()")); }

    public void inside(UUID organization, Runnable work) { Tenant.run(organization, () -> transactions.executeWithoutResult(t -> work.run())); }

    public void each(String function, Consumer<UUID> work) {
        for (var id : organizations(function)) {
            try {
                inside(id, () -> work.accept(id));
            } catch (RuntimeException e) {
                log.error("background work for organization {} failed", id, e); // the others still get theirs
            }
        }
    }

    /** After the current transaction, on another thread, in the same organization. */
    public void later(Runnable work) {
        var organization = Tenant.current().organizationId();
        Runnable start = () -> Thread.startVirtualThread(() -> {
            try { Tenant.run(organization, work); } catch (RuntimeException e) { log.error("background work for organization {} failed", organization, e); }
        });
        org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(new org.springframework.transaction.support.TransactionSynchronization() { @Override public void afterCommit() { start.run(); } });
    }

    public <T> T transaction(java.util.function.Supplier<T> work) { return transactions.execute(t -> work.get()); }
}
