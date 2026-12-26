package com.aegisone.assets;

import com.aegisone.audit.Audit;
import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import com.aegisone.vulnerabilities.VulnerabilityService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
@Transactional
public class AssetService {
    private final AssetRepository assets;
    private final VulnerabilityService vulnerabilities;
    private final Audit audit;
    private final Db db;

    AssetService(AssetRepository assets, VulnerabilityService vulnerabilities, Audit audit, Db db) { this.assets = assets; this.vulnerabilities = vulnerabilities; this.audit = audit; this.db = db; }

    @Transactional(readOnly = true)
    public Map<String, Object> list(String q, String kind, String status, Boolean exposed, Integer limit, String cursor) { return assets.page(q, kind, status, exposed, limit, cursor); }

    @Transactional(readOnly = true)
    public Row detail(UUID id) {
        var view = assets.view(id);
        var raw = db.one("SELECT checks, facts, expected_ports, software_checked_at FROM assets WHERE id = :id", "id", id);
        var facts = (Map<?, ?>) raw.get("facts");
        view.put("checks", raw.get("checks"));
        view.put("tls", facts.get("tls"));
        view.put("services", facts.containsKey("services") ? facts.get("services") : List.of());
        view.put("dns", facts.containsKey("address") ? List.of(Map.of("type", "Address", "value", facts.get("address"))) : List.of());
        view.put("expected_ports", raw.get("expected_ports"));
        view.put("software_checked_at", raw.get("software_checked_at"));
        view.put("software", assets.software(id));
        view.put("changes", assets.changes(id));
        view.put("links", assets.links(id));
        view.put("scans", assets.scans(id));
        view.put("findings", vulnerabilities.openOf(id));
        return view;
    }

    private static final String HOST = "^([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\\.)+[a-z][a-z0-9-]*$";

    public Row create(String kind, String name, String environment, int criticality, int impact, UUID owner) {
        name = name.strip();
        if (kind.equals("domain")) { name = name.toLowerCase().replaceFirst("\\.$", ""); if (!name.matches(HOST)) throw ApiException.invalid("Enter a domain such as shop.example.com, without https:// or a path."); }
        if (kind.equals("ip")) { try { if (!name.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException(); name = java.net.InetAddress.getByName(name).getHostAddress(); } catch (java.net.UnknownHostException | IllegalArgumentException e) { throw ApiException.invalid("Enter one IP address."); } }
        if (db.value(Boolean.class, "SELECT EXISTS (SELECT 1 FROM assets WHERE kind = :k AND lower(name) = lower(:n) AND archived_at IS NULL)", "k", kind, "n", name)) throw ApiException.conflict("This system is already in the list.");
        var id = assets.insert(kind, name, kind.equals("ip") ? name : null, environment, criticality, impact, owner, name.toLowerCase().matches(HOST) ? assets.proofFor(name) : null, "manual");
        assets.changed(id, null, "System", null, "added");
        audit.log("asset.created", name);
        return assets.view(id);
    }

    public Row change(UUID id, Integer criticality, Integer impact, List<Integer> expectedPorts, String environment, List<String> tags) {
        var a = assets.raw(id);
        db.change("UPDATE assets SET criticality = coalesce(:c, criticality), business_impact = coalesce(:i, business_impact), expected_ports = coalesce(cast(:p AS int[]), expected_ports), environment = coalesce(:e, environment), tags = coalesce(cast(:t AS text[]), tags), updated_at = now() WHERE id = :id",
            "id", id, "c", criticality, "i", impact, "p", expectedPorts == null ? null : expectedPorts.toArray(Integer[]::new), "e", environment, "t", tags == null ? null : tags.toArray(String[]::new));
        if (criticality != null || impact != null) vulnerabilities.prioritize(id); // importance is part of the priority
        audit.log("asset.changed", a.text("name"));
        return assets.view(id);
    }

    public void own(UUID id, UUID owner) {
        var a = assets.raw(id);
        db.change("UPDATE assets SET owner_id = :o, updated_at = now() WHERE id = :id", "id", id, "o", owner);
        audit.log("asset.owner_changed", a.text("name"));
    }

    public void remove(UUID id) {
        var a = assets.raw(id);
        db.change("UPDATE assets SET archived_at = now() WHERE id = :id", "id", id);
        db.change("DELETE FROM asset_vulnerabilities WHERE asset_id = :id", "id", id);
        db.change("DELETE FROM asset_software WHERE asset_id = :id", "id", id);
        db.change("DELETE FROM asset_links WHERE from_asset_id = :id OR to_asset_id = :id", "id", id);
        audit.log("asset.removed", a.text("name"));
    }

    /** From a lockfile, a requirements file or an SBOM. */
    public Map<String, Object> importSoftware(UUID id, String filename, String content) {
        var name = filename == null ? "" : filename;
        return software(id, Software.read(name, content, db.mapper()), name.contains("lock") ? "lockfile" : "sbom");
    }

    /** Replaces the software list, then looks for known vulnerabilities in the background. */
    public Map<String, Object> software(UUID id, List<Software.Item> items, String source) {
        var a = assets.raw(id);
        db.change("DELETE FROM asset_software WHERE asset_id = :id", "id", id);
        for (var i : items) db.change("INSERT INTO asset_software (organization_id, asset_id, ecosystem, name, version, source) VALUES (app.current_org(), :a, :e, :n, :v, :s) ON CONFLICT DO NOTHING", "a", id, "e", i.ecosystem(), "n", i.name(), "v", i.version(), "s", source);
        db.change("UPDATE assets SET software_checked_at = NULL WHERE id = :id", "id", id); // not compared yet, which is not the same as "nothing found"
        audit.log("asset.software_changed", a.text("name"), Map.of("packages", String.valueOf(items.size())));
        vulnerabilities.assessLater(id);
        return Map.of("packages", items.size());
    }

    public Row link(UUID from, UUID to, String relation, String weakness, String note, String fix) {
        if (from.equals(to)) throw ApiException.invalid("A system cannot be connected to itself.");
        var a = assets.raw(from);
        assets.raw(to);
        if (weakness != null && (note == null || note.isBlank())) throw ApiException.invalid("Describe the weakness, so others understand it.");
        db.change("""
            INSERT INTO asset_links (organization_id, from_asset_id, to_asset_id, relation, weakness, note, fix) VALUES (app.current_org(), :f, :t, :r, :w, :n, :x)
            ON CONFLICT (organization_id, from_asset_id, to_asset_id, relation) DO UPDATE SET weakness = excluded.weakness, note = excluded.note, fix = excluded.fix, source = 'manual'""",
            "f", from, "t", to, "r", relation, "w", weakness, "n", note == null ? "" : note.strip(), "x", fix == null ? "" : fix.strip());
        audit.log("asset.connected", a.text("name"));
        return detail(from);
    }

    public void unlink(UUID link) {
        if (db.change("DELETE FROM asset_links WHERE id = :id", "id", link) == 0) throw ApiException.missing("Connection");
        audit.log("asset.disconnected", null);
    }
}
