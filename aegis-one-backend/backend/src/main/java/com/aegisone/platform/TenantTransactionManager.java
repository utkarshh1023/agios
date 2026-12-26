package com.aegisone.platform;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.jdbc.datasource.ConnectionHolder;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.stereotype.Component;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.sql.SQLException;

/**
 * Tells PostgreSQL who is asking, as the first statement of each transaction. The setting is local to the
 * transaction, so a pooled connection never carries it over. Without a tenant, row-level security shows nothing.
 */
@Component("transactionManager")
class TenantTransactionManager extends JpaTransactionManager {
    TenantTransactionManager(EntityManagerFactory factory) { super(factory); }

    @Override
    protected void doBegin(Object transaction, TransactionDefinition definition) {
        super.doBegin(transaction, definition);
        var tenant = Tenant.current();
        try {
            var connection = ((ConnectionHolder) TransactionSynchronizationManager.getResource(getDataSource())).getConnection();
            try (var statement = connection.prepareStatement("SELECT set_config('app.organization_id', ?, true), set_config('app.user_id', ?, true)")) {
                statement.setString(1, tenant == null || tenant.organizationId() == null ? "" : tenant.organizationId().toString());
                statement.setString(2, tenant == null || tenant.userId() == null ? "" : tenant.userId().toString());
                statement.execute();
            }
        } catch (SQLException | RuntimeException e) {
            super.doCleanupAfterCompletion(transaction);
            throw new CannotCreateTransactionException("The tenant could not be set", e);
        }
    }
}
