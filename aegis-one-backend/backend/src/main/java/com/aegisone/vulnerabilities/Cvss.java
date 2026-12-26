package com.aegisone.vulnerabilities;

import java.util.HashMap;
import java.util.Map;

/** The CVSS 3.0 and 3.1 base score, calculated from its vector as the FIRST specification describes. */
final class Cvss {
    private Cvss() {}

    /** The score, or null when the vector is of another version or incomplete. */
    static Double score(String vector) {
        if (vector == null || !vector.matches("CVSS:3\\.[01]/.*")) return null;
        var m = new HashMap<String, String>();
        for (var part : vector.split("/")) { var kv = part.split(":", 2); if (kv.length == 2) m.put(kv[0], kv[1]); }
        try {
            boolean changed = m.get("S").equals("C");
            double av = Map.of("N", .85, "A", .62, "L", .55, "P", .2).get(m.get("AV")), ac = Map.of("L", .77, "H", .44).get(m.get("AC")), ui = Map.of("N", .85, "R", .62).get(m.get("UI"));
            double pr = Map.of("N", .85, "L", changed ? .68 : .62, "H", changed ? .5 : .27).get(m.get("PR"));
            var cia = Map.of("H", .56, "L", .22, "N", 0d);
            double iss = 1 - (1 - cia.get(m.get("C"))) * (1 - cia.get(m.get("I"))) * (1 - cia.get(m.get("A")));
            double impact = changed ? 7.52 * (iss - .029) - 3.25 * Math.pow(iss - .02, 15) : 6.42 * iss, exploitability = 8.22 * av * ac * pr * ui;
            return impact <= 0 ? 0d : roundUp(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10));
        } catch (NullPointerException e) { return null; }
    }

    private static double roundUp(double x) { long i = Math.round(x * 100_000); return i % 10_000 == 0 ? i / 100_000d : (Math.floorDiv(i, 10_000) + 1) / 10d; }
    static String severity(Double s) { return s == null ? null : s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : s > 0 ? "low" : "informational"; }
}
