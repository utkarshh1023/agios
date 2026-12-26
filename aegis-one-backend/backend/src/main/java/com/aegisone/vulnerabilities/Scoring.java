package com.aegisone.vulnerabilities;

import java.util.LinkedHashMap;
import java.util.Map;

/** The published formulas. contracts/scoring_cases.json holds cases that this class, the console and the reference must all match. */
public final class Scoring {
    public static final Map<String, Integer> WEIGHTS = new LinkedHashMap<>();
    private static final Map<String, Double> VULNERABILITY = Map.of("critical", 10d, "high", 4d, "medium", 1d, "low", .25), CHECK = Map.of("critical", 10d, "high", 5d, "medium", 2d, "low", 1d),
        THREAT = Map.of("incident_critical", 25d, "incident_high", 12d, "incident_medium", 5d, "incident_low", 1d, "alert_critical", 15d, "alert_high", 6d, "alert_medium", 2d);

    static { WEIGHTS.put("vulnerabilities", 30); WEIGHTS.put("threats", 25); WEIGHTS.put("exposure", 15); WEIGHTS.put("cloud", 15); WEIGHTS.put("access", 15); }

    private Scoring() {}

    private static int round(double x) { return (int) (x + .5); }

    public record Priority(int score, String band, int dueInDays, boolean severityAssumed, Map<String, Double> parts) {
        public Map<String, Object> view() { return Map.of("score", score, "band", band, "due_in_days", dueInDays, "severity_assumed", severityAssumed, "parts", parts); }
    }

    public static Priority priority(Double cvss, Double epss, boolean exploited, int criticality, Boolean exposed, int impact) {
        var parts = new LinkedHashMap<String, Double>();
        parts.put("severity", 35 * (cvss == null ? 7 : cvss) / 10);
        parts.put("exploitability", 25 * (exploited ? 1 : Math.min(1, (epss == null ? 0 : epss) / .5)));
        parts.put("asset_importance", 15d * (criticality - 1) / 4);
        parts.put("exposure", 15 * (exposed == null ? .6 : exposed ? 1 : .2));
        parts.put("business_impact", 10d * (impact - 1) / 4);
        int score = round(parts.values().stream().mapToDouble(d -> d).sum());
        if (exploited && Boolean.TRUE.equals(exposed)) score = Math.max(score, 90);
        var band = score >= 80 ? "critical" : score >= 60 ? "high" : score >= 35 ? "medium" : "low";
        parts.replaceAll((k, v) -> Math.round(v * 100) / 100d);
        return new Priority(score, band, Map.of("critical", 7, "high", 30, "medium", 90, "low", 180).get(band), cvss == null, parts);
    }

    private static double sum(Map<String, Integer> counts, Map<String, Double> points) { return counts.entrySet().stream().mapToDouble(e -> points.getOrDefault(e.getKey(), 0d) * e.getValue()).sum(); }
    public static double vulnerabilities(Map<String, Integer> open, Map<String, Integer> overdue, int assets) { return Math.max(0, 100 - (sum(open, VULNERABILITY) + .5 * sum(overdue, VULNERABILITY)) * 10 / Math.max(10, assets)); }
    public static double threats(Map<String, Integer> counts) { return Math.max(0, 100 - sum(counts, THREAT)); }
    public static Double checks(Map<String, Integer> passed, Map<String, Integer> failed) { double good = sum(passed, CHECK), bad = sum(failed, CHECK); return good + bad == 0 ? null : 100 * good / (good + bad); }

    /** score is null when less than half of the picture is measured. */
    public static Map<String, Object> posture(Map<String, Double> factors, boolean openCritical, Map<String, Integer> weights) {
        double total = 0, sum = 0;
        for (var e : factors.entrySet()) if (e.getValue() != null) { total += weights.get(e.getKey()); sum += weights.get(e.getKey()) * e.getValue(); }
        int coverage = round(100 * total / weights.values().stream().mapToInt(i -> i).sum());
        var result = new LinkedHashMap<String, Object>();
        Integer score = coverage < 50 ? null : Integer.valueOf(round(sum / total));
        boolean capped = score != null && openCritical && score > 59;
        if (capped) score = 59;
        result.put("score", score);
        result.put("band", score == null ? "not enough data" : score >= 80 ? "strong" : score >= 60 ? "fair" : score >= 40 ? "weak" : "at risk");
        result.put("coverage", coverage);
        result.put("capped", capped);
        return result;
    }
}
