package com.aegisone.attackgraph;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/** Finds the ways from an entry point to something valuable. Reads configuration only; it never tries anything. */
public final class AttackPaths {
    public record Node(String id, String kind, String label, Object assetId, boolean isEntryPoint, int value, String detail) {}
    public record Edge(String id, String from, String to, String relation, String weakness, double difficulty, String evidence, String fix) {}
    public record Step(Edge edge, Node from, Node to) {}
    public record Path(String id, String name, Node entry, Node target, List<String> edgeIds, List<Step> steps, int riskScore) {}
    public record Fix(List<String> edgeIds, String fix, int removes) {}
    public record Report(List<Path> items, Fix bestFix, boolean complete) {}

    static final int MAX_STEPS = 8, MIN_VALUE = 4, MAX_WORK = 200_000;

    private final Map<String, Node> nodes = new HashMap<>();
    private final Map<String, List<Edge>> from = new HashMap<>();
    private final List<Path> found = new ArrayList<>();
    private int work;

    private AttackPaths() {}

    public static Report find(List<Node> nodes, List<Edge> edges, Set<String> removed, int limit) {
        var p = new AttackPaths();
        nodes.forEach(n -> p.nodes.put(n.id(), n));
        // The easy ways first, so that a very large graph still shows the worst paths.
        edges.stream().filter(e -> !removed.contains(e.id())).sorted(Comparator.comparingDouble(Edge::difficulty)).forEach(e -> p.from.computeIfAbsent(e.from(), k -> new ArrayList<>()).add(e));
        for (var n : nodes) if (n.isEntryPoint()) p.walk(n, n, new ArrayList<>(), new HashSet<>(Set.of(n.id())));
        var items = p.found.stream().sorted(Comparator.comparingInt((Path x) -> -x.riskScore()).thenComparingInt(x -> x.edgeIds().size()).thenComparing(Path::id)).limit(limit).toList();
        // One change can close several steps, so paths are counted per fix and not per step.
        var count = new LinkedHashMap<String, Integer>();
        for (var x : items) x.steps().stream().map(s -> s.edge().fix()).filter(f -> f != null && !f.isEmpty()).collect(Collectors.toCollection(LinkedHashSet::new)).forEach(f -> count.merge(f, 1, Integer::sum));
        String best = null;
        for (var e : count.entrySet()) if (best == null || e.getValue() > count.get(best)) best = e.getKey();
        var fix = best;
        return new Report(items, fix == null ? null : new Fix(edges.stream().filter(e -> fix.equals(e.fix())).map(Edge::id).toList(), fix, count.get(fix)), p.work <= MAX_WORK);
    }

    private void walk(Node entry, Node at, List<Edge> trail, Set<String> seen) {
        if (at.value() >= MIN_VALUE && !at.kind().equals("iam_role") && trail.stream().anyMatch(e -> e.weakness() != null)) {
            double ease = trail.stream().mapToDouble(e -> 1 - e.difficulty() / 2).reduce(1, (a, b) -> a * b);
            var ids = trail.stream().map(Edge::id).toList();
            found.add(new Path(String.join("|", ids), entry.label() + " to " + at.label(), entry, at, ids, trail.stream().map(e -> new Step(e, nodes.get(e.from()), nodes.get(e.to()))).filter(s -> Objects.nonNull(s.from()) && Objects.nonNull(s.to())).toList(), (int) Math.round(100 * at.value() * ease / 5)));
        }
        if (trail.size() == MAX_STEPS) return;
        for (var e : from.getOrDefault(at.id(), List.of())) {
            var next = nodes.get(e.to());
            if (next == null || seen.contains(next.id()) || ++work > MAX_WORK) continue;
            trail.add(e);
            seen.add(next.id());
            walk(entry, next, trail, seen);
            seen.remove(next.id());
            trail.removeLast();
        }
    }
}
