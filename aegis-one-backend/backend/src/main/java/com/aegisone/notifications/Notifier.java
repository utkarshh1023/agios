package com.aegisone.notifications;

import com.aegisone.platform.Db;
import com.aegisone.platform.Mailer;
import com.aegisone.platform.Settings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.UUID;

/** Tells people what needs them, and open consoles that something changed. */
@Service
public class Notifier {
    private final Db db;
    private final Live live;
    private final Mailer mailer;
    private final Settings settings;

    Notifier(Db db, Live live, Mailer mailer, Settings settings) { this.db = db; this.live = live; this.mailer = mailer; this.settings = settings; }

    /** Everyone who holds the permission gets a notice. Urgent ones also go out by mail. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void tell(String kind, String title, String link, String permission, boolean urgent) {
        var short_ = title.length() > 200 ? title.substring(0, 199) + "…" : title;
        for (var r : db.list("""
            INSERT INTO notifications (organization_id, user_id, kind, title, link)
            SELECT m.organization_id, m.user_id, :kind, :title, :link FROM organization_members m JOIN role_permissions p USING (role_code)
            WHERE m.organization_id = app.current_org() AND m.status = 'active' AND p.permission_code = :permission RETURNING (SELECT email FROM users WHERE id = user_id) AS email""",
            "kind", kind, "title", short_, "link", link, "permission", permission))
            if (urgent) mailer.send(r.text("email"), "AEGIS ONE: " + short_, short_ + "\n\n" + settings.publicUrl() + link);
        changed();
    }

    @Transactional(readOnly = true)
    public java.util.List<Db.Row> mine() { return db.list("SELECT id, kind, title, link, created_at, read_at FROM notifications WHERE user_id = app.current_user_id() ORDER BY created_at DESC LIMIT 30"); }

    @Transactional
    public void read() { db.change("UPDATE notifications SET read_at = now() WHERE user_id = app.current_user_id() AND read_at IS NULL"); }

    /** After the commit, open consoles of this organization load again. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void changed() {
        var organization = db.value(UUID.class, "SELECT app.current_org()");
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() { @Override public void afterCommit() { live.push(organization); } });
    }
}
