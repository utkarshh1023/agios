package com.aegisone.assets;

import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.platform.Sql;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@Repository
class AssetRepository {
    static final String VIEW = """
        SELECT a.id, a.kind, a.name, host(CASE WHEN a.address ~ '^[0-9a-fA-F.:]+$' THEN cast(a.address AS inet) END) AS address, a.environment, a.criticality, a.business_impact, a.internet_exposed, %s AS owner,
               a.authorization_id, a.source, a.tags, a.risk AS risk_score, a.status, a.open_findings, a.last_scanned_at FROM asset_overview a""".formatted(Sql.person("a.owner_id"));
    private final Db db;

    AssetRepository(Db db) { this.db = db; }

    Map<String, Object> page(String q, String kind, String status, Boolean exposed, Integer limit, String cursor) {
        return db.page(VIEW + "\n" + """
            WHERE (a.name ILIKE :q OR a.address ILIKE :q OR array_to_string(a.tags, ' ') ILIKE :q) AND (cardinality(cast(:kind AS text[])) = 0 OR a.kind = ANY (cast(:kind AS text[])))
             AND (cardinality(cast(:status AS text[])) = 0 OR a.status = ANY (cast(:status AS text[]))) AND (cast(:exposed AS boolean) IS NULL OR a.internet_exposed = :exposed)""",
            "risk_score DESC, name", limit, cursor, "q", Db.like(q), "kind", Db.set(kind), "status", Db.set(status), "exposed", exposed);
    }

    Row view(UUID id) { return db.find(VIEW + " WHERE a.id = :id", "id", id).orElseThrow(() -> ApiException.missing("Asset")); }
    Row raw(UUID id) { return db.find("SELECT * FROM assets WHERE id = :id AND archived_at IS NULL FOR UPDATE", "id", id).orElseThrow(() -> ApiException.missing("Asset")); }

    UUID insert(String kind, String name, String address, String environment, int criticality, int impact, UUID owner, UUID authorization, String source) {
        return db.one("""
            INSERT INTO assets (organization_id, kind, name, address, environment, criticality, business_impact, owner_id, authorization_id, source)
            VALUES (app.current_org(), :kind, :name, :address, :environment, :criticality, :impact, :owner, :authorization, :source)
            ON CONFLICT (organization_id, kind, name) DO UPDATE SET archived_at = NULL, updated_at = now() WHERE assets.archived_at IS NOT NULL RETURNING id""",
            "kind", kind, "name", name, "address", address, "environment", environment, "criticality", criticality, "impact", impact, "owner", owner, "authorization", authorization, "source", source).id("id");
    }

    List<Row> software(UUID id) { return db.list("SELECT ecosystem, name, version FROM asset_software WHERE asset_id = :id ORDER BY name, version", "id", id); }
    List<Row> changes(UUID id) { return db.list("SELECT changed_at AS at, field, old_value ->> 'text' AS \"from\", new_value ->> 'text' AS \"to\" FROM asset_changes WHERE asset_id = :id ORDER BY changed_at DESC, id DESC LIMIT 100", "id", id); }
    List<Row> scans(UUID id) { return db.list("SELECT id, kind, status, error, queued_at, finished_at FROM asset_scans WHERE asset_id = :id ORDER BY queued_at DESC LIMIT 50", "id", id); }
    List<Row> links(UUID id) {
        return db.list("""
            SELECT l.id, l.relation, l.weakness, l.note, l.fix, l.source, l.from_asset_id = :id AS outgoing, o.id AS asset_id, o.name AS asset_name
            FROM asset_links l JOIN assets o ON o.id = CASE WHEN l.from_asset_id = :id THEN l.to_asset_id ELSE l.from_asset_id END
            WHERE (l.from_asset_id = :id OR l.to_asset_id = :id) AND o.archived_at IS NULL ORDER BY outgoing DESC, o.name""", "id", id);
    }

    void changed(UUID asset, UUID scan, String field, String from, String to) {
        db.change("INSERT INTO asset_changes (organization_id, asset_id, scan_id, field, old_value, new_value) VALUES (app.current_org(), :a, :s, :f, jsonb_build_object('text', cast(:from AS text)), jsonb_build_object('text', cast(:to AS text)))", "a", asset, "s", scan, "f", field, "from", from, "to", to);
    }

    /** The current proof that covers this name, if there is one. */
    UUID proofFor(String name) {
        return db.find("""
            SELECT id FROM scan_authorizations WHERE status = 'verified' AND expires_at > now() AND scope_kind = 'domain'
            AND (lower(:n) = scope_value OR right(lower(:n), length(scope_value) + 1) = '.' || scope_value) ORDER BY length(scope_value) DESC LIMIT 1""", "n", name).map(r -> r.id("id")).orElse(null);
    }
}
