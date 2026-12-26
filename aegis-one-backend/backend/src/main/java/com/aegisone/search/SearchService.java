package com.aegisone.search;

import com.aegisone.platform.Caller;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;

/** One box for everything the person may read. */
@Service
public class SearchService {
    private final Db db;

    SearchService(Db db) { this.db = db; }

    @Transactional(readOnly = true)
    public List<Row> search(String q) {
        if (q.strip().length() < 2) return List.of();
        var me = Caller.current();
        var parts = new ArrayList<String>();
        if (me.can("assets:read")) parts.add("(SELECT 'System' AS type, name AS title, initcap(replace(kind, '_', ' ')) AS detail, '/attack-surface/' || id AS link FROM assets WHERE archived_at IS NULL AND (name ILIKE :q OR address ILIKE :q) ORDER BY name LIMIT 5)");
        if (me.can("vulns:read")) parts.add("(SELECT 'Vulnerability', coalesce(v.title, f.cve_id), f.cve_id || ' on ' || a.name, '/vulnerabilities/' || f.id FROM asset_vulnerabilities f JOIN vulnerabilities v USING (cve_id) JOIN assets a ON a.id = f.asset_id WHERE f.cve_id ILIKE :q OR v.title ILIKE :q ORDER BY f.priority_score DESC LIMIT 5)");
        if (me.can("incidents:read")) parts.add("(SELECT 'Incident', title, 'INC-' || number, '/incidents/' || id FROM incidents WHERE title ILIKE :q OR summary ILIKE :q OR 'INC-' || number ILIKE :q ORDER BY number DESC LIMIT 5)");
        if (me.can("alerts:read")) parts.add("(SELECT 'Alert', title, initcap(severity), '/threats/' || id FROM alerts WHERE title ILIKE :q OR entity ILIKE :q ORDER BY last_seen_at DESC LIMIT 5)");
        return parts.isEmpty() ? List.of() : db.list(String.join(" UNION ALL ", parts), "q", Db.like(q));
    }
}
