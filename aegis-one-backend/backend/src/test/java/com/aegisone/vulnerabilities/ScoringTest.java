package com.aegisone.vulnerabilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The same cases that the console and the Python reference are checked against. */
class ScoringTest {
    private final JsonNode cases = new JsonMapper().readTree(Path.of("../contracts/scoring_cases.json").toFile());

    private static Double number(JsonNode n) { return n.isNull() || n.isMissingNode() ? null : n.asDouble(); }
    private static Map<String, Integer> counts(JsonNode n) { var m = new HashMap<String, Integer>(); n.properties().forEach(e -> m.put(e.getKey(), e.getValue().asInt())); return m; }

    @Test
    void prioritiesMatchTheContract() {
        assertTrue(cases.path("priority").size() > 3);
        for (var c : cases.path("priority")) {
            var i = c.path("input");
            var p = Scoring.priority(number(i.path("cvss")), number(i.path("epss")), i.path("known_exploited").asBoolean(), i.path("criticality").asInt(), i.path("exposed").isNull() ? null : i.path("exposed").asBoolean(), i.path("impact").asInt());
            var e = c.path("expected");
            assertEquals(e.path("score").asInt(), p.score(), i::toString);
            assertEquals(e.path("band").asString(), p.band());
            assertEquals(e.path("due_in_days").asInt(), p.dueInDays());
            assertEquals(e.path("severity_assumed").asBoolean(), p.severityAssumed());
            e.path("parts").properties().forEach(x -> assertEquals(x.getValue().asDouble(), p.parts().get(x.getKey()), .011));
        }
    }

    @Test
    void postureMatchesTheContract() {
        for (var c : cases.path("posture")) {
            var factors = new LinkedHashMap<String, Double>();
            c.path("input").path("factors").properties().forEach(e -> factors.put(e.getKey(), number(e.getValue())));
            var actual = Scoring.posture(factors, c.path("input").path("open_critical_incident").asBoolean(), Scoring.WEIGHTS);
            c.path("expected").properties().forEach(e -> assertEquals(e.getValue().isNull() ? "null" : e.getValue().asString(), String.valueOf(actual.get(e.getKey())), c::toString));
        }
        // The factors by hand: one critical and one overdue high of ten systems, an open high incident, five of eight weighted checks.
        assertEquals(100 - 10 - 4 - 2, Scoring.vulnerabilities(Map.of("critical", 1, "high", 1), Map.of("high", 1), 3), .001);
        assertEquals(88, Scoring.threats(Map.of("incident_high", 1, "alert_low", 9)), .001);
        assertEquals(62.5, Scoring.checks(Map.of("high", 1), Map.of("medium", 1, "low", 1)), .001);
        assertNull(Scoring.checks(Map.of(), Map.of()));
    }

    /** Values from the FIRST calculator and well-known CVEs. */
    @ParameterizedTest
    @CsvSource({"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H,10.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H,7.5", "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N,6.1",
        "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H,7.8", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N,4.8", "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N,0.0", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H,9.9"})
    void cvssBaseScores(String vector, double expected) { assertEquals(expected, Cvss.score(vector)); }

    @Test
    void otherVersionsAreNotGuessed() {
        assertNull(Cvss.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"));
        assertNull(Cvss.score("CVSS:3.1/AV:N/AC:L"));
        assertNull(Cvss.score(null));
    }

    @ParameterizedTest
    @CsvSource({"1.10.0,1.9.9,1", "2.0.0,2.0.0-rc1,1", "1.0,1.0,0", "4.17.20,4.17.21,-1", "1.0.0-beta2,1.0.0-beta10,-1"})
    void versionOrder(String a, String b, int sign) { assertEquals(sign, Integer.signum(VulnerabilityService.compare(a, b))); }
}
