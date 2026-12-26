package com.aegisone.attackgraph;

import com.aegisone.attackgraph.AttackPaths.Edge;
import com.aegisone.attackgraph.AttackPaths.Node;
import com.aegisone.platform.Db;
import com.aegisone.platform.Db.Row;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The digital twin: built from the inventory, checks, vulnerabilities, connections and AWS settings each time it is read, so it is never out of date. */
@Service
@Transactional(readOnly = true)
public class GraphService {
    private static final Map<String, String> KINDS = Map.of("domain", "application", "ip", "server", "server", "server", "application", "application", "database", "database", "storage", "storage", "cloud_resource", "cloud_resource");
    private static final Map<String, Double> DIFFICULTY = Map.of("public_exposure", .3, "misconfiguration", .4, "weak_access_control", .4, "excessive_permission", .3);
    private final Db db;

    GraphService(Db db) { this.db = db; }

    public record Graph(List<Node> nodes, List<Edge> edges, Object collectedAt) {}

    public Graph graph() {
        var nodes = new LinkedHashMap<String, Node>();
        var edges = new LinkedHashMap<String, Edge>();
        var internet = new Node("internet", "internet", "Internet", null, true, 1, "Anyone, anywhere.");
        var assets = db.list("SELECT id, kind, name, environment, criticality, business_impact, internet_exposed, facts, expected_ports, checks FROM asset_overview ORDER BY name");
        // The easiest open vulnerability of each system: known attacks first, then the likelihood.
        var holes = new HashMap<Object, Row>();
        db.list("""
            SELECT DISTINCT ON (f.asset_id) f.asset_id, f.cve_id, coalesce(v.title, f.cve_id) AS title, f.fix, v.known_exploited_since IS NOT NULL AS exploited, v.epss FROM asset_vulnerabilities f JOIN vulnerabilities v USING (cve_id)
            WHERE f.status IN ('open', 'in_progress') AND f.priority_reason ->> 'band' IN ('critical', 'high') ORDER BY f.asset_id, exploited DESC, v.epss DESC NULLS LAST""").forEach(r -> holes.put(r.id("asset_id"), r));
        for (var a : assets) {
            var id = a.id("id").toString();
            nodes.put(id, new Node(id, KINDS.getOrDefault(a.text("kind"), "server"), a.text("name"), a.id("id"), false, Math.max(a.number("criticality"), a.number("business_impact")), a.text("environment").equals("production") ? "In production." : "Environment: " + a.text("environment") + "."));
        }
        for (var a : assets) if (a.is("internet_exposed")) {
            var id = a.id("id").toString();
            var expected = (List<?>) a.get("expected_ports");
            var open = ((Map<?, ?>) a.get("facts")).get("services") instanceof List<?> l ? l.stream().map(x -> (Map<?, ?>) x).filter(s -> !Boolean.TRUE.equals(s.get("expected")) && !expected.contains(((Number) s.get("port")).intValue())).toList() : List.<Map<?, ?>>of();
            nodes.putIfAbsent("internet", internet);
            if (holes.containsKey(a.id("id"))) add(edges, vulnerable("internet", id, holes.get(a.id("id"))));
            else if (!open.isEmpty()) { var s = open.getFirst(); add(edges, edge("internet", id, "can_access", "public_exposure", .3, "Port " + s.get("port") + " (" + s.get("name") + ") answers from the internet and is not marked as expected.", "Close port " + s.get("port") + " on " + a.text("name") + " to the internet.")); }
            else add(edges, edge("internet", id, "can_access", null, .9, "Reachable from the internet, as expected.", null));
        }
        for (var l : db.list("SELECT l.from_asset_id, l.to_asset_id, l.relation, l.weakness, l.note, l.fix, f.name AS from_name, t.name AS to_name FROM asset_links l JOIN assets f ON f.id = l.from_asset_id JOIN assets t ON t.id = l.to_asset_id WHERE f.archived_at IS NULL AND t.archived_at IS NULL")) {
            String from = l.id("from_asset_id").toString(), to = l.id("to_asset_id").toString();
            if (l.text("weakness") == null && holes.containsKey(l.id("to_asset_id"))) add(edges, vulnerable(from, to, holes.get(l.id("to_asset_id"))));
            else add(edges, edge(from, to, l.text("relation"), l.text("weakness"), l.text("weakness") == null ? .5 : DIFFICULTY.get(l.text("weakness")), l.text("note").isEmpty() ? l.text("from_name") + " is connected to " + l.text("to_name") + "." : l.text("note"), l.text("fix").isEmpty() ? null : l.text("fix")));
        }
        cloud(nodes, edges, assets, internet);
        var known = nodes.keySet();
        var usable = edges.values().stream().filter(e -> known.contains(e.from()) && known.contains(e.to())).toList();
        return new Graph(List.copyOf(nodes.values()), usable, db.value(Instant.class, "SELECT greatest((SELECT max(last_scanned_at) FROM assets), (SELECT max(last_assessed_at) FROM cloud_accounts), (SELECT max(updated_at) FROM assets), (SELECT created_at FROM organizations WHERE id = app.current_org()))"));
    }

    @SuppressWarnings("unchecked")
    private void cloud(Map<String, Node> nodes, Map<String, Edge> edges, List<Row> assets, Node internet) {
        var byAddress = new HashMap<Object, String>();
        for (var a : assets) if (((Map<?, ?>) a.get("facts")).get("address") != null) byAddress.put(((Map<?, ?>) a.get("facts")).get("address"), a.id("id").toString());
        var ids = new HashMap<String, String>();
        var rows = db.list("SELECT id, arn, resource_type, region, configuration FROM cloud_resources ORDER BY arn");
        for (var r : rows) {
            var c = (Map<String, Object>) r.get("configuration");
            // The same machine seen from outside and from inside AWS is one node.
            var same = byAddress.get(c.get("public_ip"));
            var id = same != null ? same : r.id("id").toString();
            ids.put(r.text("arn"), id);
            if (same == null && c.get("kind") != null) nodes.put(id, new Node(id, (String) c.get("kind"), (String) c.get("name"), null, false, ((Number) c.getOrDefault("value", 2)).intValue(), "AWS, " + r.text("region") + ". " + c.getOrDefault("detail", "")));
        }
        for (var r : rows) for (var l : (List<Map<String, Object>>) ((Map<String, Object>) r.get("configuration")).getOrDefault("links", List.of())) {
            var from = "internet".equals(l.get("from")) ? "internet" : ids.get((String) l.get("from"));
            var to = ids.get((String) l.get("to"));
            if (from == null || to == null || from.equals(to)) continue;
            if (from.equals("internet")) nodes.putIfAbsent("internet", internet);
            var weakness = (String) l.get("weakness");
            add(edges, edge(from, to, (String) l.get("relation"), weakness, weakness == null ? .5 : DIFFICULTY.getOrDefault(weakness, .5), (String) l.get("note"), (String) l.get("fix")));
        }
    }

    private static Edge vulnerable(String from, String to, Row hole) {
        double likely = hole.is("exploited") ? 1 : hole.get("epss") == null ? 0 : (Double) hole.get("epss");
        return edge(from, to, "can_access", "vulnerable_dependency", Math.max(.1, .6 - likely / 2), hole.text("title") + " (" + hole.text("cve_id") + ") is open there" + (hole.is("exploited") ? ", and attackers are using it." : "."), hole.text("fix"));
    }

    private static Edge edge(String from, String to, String relation, String weakness, double difficulty, String evidence, String fix) { return new Edge(from + ">" + to, from, to, relation, weakness, difficulty, evidence, fix); }
    /** Two systems can be connected in several ways. The easiest one counts. */
    private static void add(Map<String, Edge> edges, Edge e) { edges.merge(e.id(), e, (a, b) -> a.difficulty() <= b.difficulty() ? a : b); }

    public AttackPaths.Report paths(Set<String> without) { var g = graph(); return AttackPaths.find(new ArrayList<>(g.nodes()), g.edges(), without, 50); }
}
