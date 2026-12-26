package com.aegisone.attackgraph;

import com.aegisone.attackgraph.AttackPaths.Edge;
import com.aegisone.attackgraph.AttackPaths.Node;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackPathsTest {
    private static Edge edge(String from, String to, String weakness, double difficulty, String fix) { return new Edge(from + ">" + to, from, to, "can_access", weakness, difficulty, "", fix); }
    private static Node node(String id, int value, boolean entry) { return new Node(id, entry ? "internet" : "server", id, null, entry, value, ""); }

    @Test
    void findsTheSamePathsAsTheConsole() {
        var file = new JsonMapper().readTree(Path.of("../contracts/path_cases.json").toFile());
        var nodes = new ArrayList<Node>();
        for (var n : file.path("nodes")) nodes.add(new Node(n.path("id").asString(), n.path("kind").asString(), n.path("label").asString(), null, n.path("is_entry_point").asBoolean(), n.path("value").asInt(), ""));
        var edges = new ArrayList<Edge>();
        for (var e : file.path("edges")) edges.add(new Edge(e.path("id").asString(), e.path("from").asString(), e.path("to").asString(), e.path("relation").asString(), e.path("weakness").isNull() ? null : e.path("weakness").asString(), e.path("difficulty").asDouble(), "", e.path("fix").isNull() ? null : e.path("fix").asString()));
        for (var c : file.path("cases")) {
            var without = new HashSet<String>();
            c.path("without").forEach(x -> without.add(x.asString()));
            var report = AttackPaths.find(nodes, edges, without, 50);
            Set<String> expected = new TreeSet<>(), actual = new TreeSet<>();
            for (JsonNode p : c.at("/expected/items")) expected.add(p.path("id").asString() + " " + p.path("name").asString() + " " + p.path("risk_score").asInt());
            report.items().forEach(p -> actual.add(p.id() + " " + p.name() + " " + p.riskScore()));
            assertEquals(expected, actual);
            assertEquals(c.at("/expected/best_fix/removes").asInt(0), report.bestFix() == null ? 0 : report.bestFix().removes());
        }
    }

    @Test
    void aWayWithoutAnyWeaknessIsNotAnAttackPath() {
        var nodes = List.of(node("net", 1, true), node("web", 2, false), node("db", 5, false));
        assertTrue(AttackPaths.find(nodes, List.of(edge("net", "web", null, .9, null), edge("web", "db", null, .5, null)), Set.of(), 50).items().isEmpty());
        var report = AttackPaths.find(nodes, List.of(edge("net", "web", "misconfiguration", .4, "Fix web"), edge("web", "db", null, .5, null), edge("db", "web", null, .5, null)), Set.of(), 50);
        assertEquals(1, report.items().size());
        assertEquals("Fix web", report.bestFix().fix());
        assertNull(AttackPaths.find(nodes, List.of(edge("web", "db", "misconfiguration", .4, "x")), Set.of(), 50).bestFix(), "nothing starts at web");
    }

    @Test
    void aDenseGraphStopsInTimeAndSaysSo() {
        var nodes = new ArrayList<Node>();
        var edges = new ArrayList<Edge>();
        for (int i = 0; i < 60; i++) { nodes.add(node("n" + i, 5, i == 0)); for (int j = 0; j < 60; j++) if (i != j) edges.add(edge("n" + i, "n" + j, "misconfiguration", .4, "f")); }
        long start = System.nanoTime();
        var report = AttackPaths.find(nodes, edges, Set.of(), 50);
        assertEquals(50, report.items().size());
        assertFalse(report.complete());
        assertTrue(System.nanoTime() - start < 5e9);
    }
}
