package com.aegisone;

import com.aegisone.vulnerabilities.VulnerabilityService;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VulnerabilitiesTest extends ApiTest {
    @Autowired VulnerabilityService service;

    @BeforeAll
    static void feeds() {
        Stubs.ANSWERS.put("/osv/v1/querybatch", c -> {
            var out = JSON.createObjectNode();
            var results = out.putArray("results");
            for (var q : JSON.readTree(c.body()).path("queries")) {
                var r = results.addObject();
                if (q.at("/package/name").asString().equals("log4j-core") && q.path("version").asString().equals("2.14.1")) r.putArray("vulns").addObject().put("id", "GHSA-jfh8-c2jp-5v3q");
                if (q.at("/package/name").asString().equals("lodash") && q.path("version").asString().equals("4.17.20")) { var v = r.putArray("vulns"); v.addObject().put("id", "GHSA-35jh-r3h4-6jhm"); v.addObject().put("id", "GHSA-gone"); }
            }
            return new Stubs.Reply(200, out.toString());
        });
        Stubs.ANSWERS.put("/osv/v1/vulns/GHSA-jfh8", c -> new Stubs.Reply(200, """
            {"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"summary":"Remote code injection in Log4j","details":"Long text","published":"2021-12-10T00:40:56Z","modified":"2025-01-01T00:00:00Z",
             "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
             "affected":[{"package":{"ecosystem":"npm","name":"log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]},{"type":"ECOSYSTEM","events":[{"introduced":"2.4"},{"fixed":"2.12.2"}]}]}]}"""));
        Stubs.ANSWERS.put("/osv/v1/vulns/GHSA-35jh", c -> new Stubs.Reply(200, """
            {"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command injection in lodash","details":"Text","published":"2021-05-06T16:05:51Z","modified":"2025-01-01T00:00:00Z",
             "affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}"""));
        Stubs.ANSWERS.put("/osv/v1/vulns/GHSA-gone", c -> new Stubs.Reply(200, "{\"id\":\"GHSA-gone\",\"withdrawn\":\"2022-01-01T00:00:00Z\"}"));
        Stubs.ANSWERS.put("/kev", c -> new Stubs.Reply(200, "{\"vulnerabilities\":[{\"cveID\":\"CVE-2021-44228\",\"dateAdded\":\"2021-12-10\"}]}"));
        Stubs.ANSWERS.put("/epss", c -> new Stubs.Reply(200, "{\"data\":[{\"cve\":\"CVE-2021-44228\",\"epss\":\"0.94\"},{\"cve\":\"CVE-2021-23337\",\"epss\":\"0.02\"}]}"));
        Stubs.ANSWERS.put("/nvd", c -> new Stubs.Reply(200, c.path().contains("23337") ? """
            {"vulnerabilities":[{"cve":{"vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}}]}}}]}""" : "{\"vulnerabilities\":[]}"));
    }

    private static Object software(Object... items) {
        var list = new java.util.ArrayList<>();
        for (int i = 0; i < items.length; i += 2) list.add(map("ecosystem", "npm", "name", items[i], "version", items[i + 1]));
        return map("items", list);
    }

    @Test
    void installedVersionsAreComparedWithAdvisories() {
        var b = owner("Vulns One");
        var id = AssetsTest.asset(b, "server", "app-01");
        b.patch("/assets/" + id, map("criticality", 5, "business_impact", 5)).is(200);
        b.put("/assets/" + id + "/software", software("log4j-core", "2.14.1", "lodash", "4.17.20", "react", "19.0.0")).is(200);
        AssetsTest.until(() -> b.get("/vulnerabilities").body().path("total").asInt() == 2);
        var items = b.get("/vulnerabilities").body().path("items");
        var log4j = items.path(0);
        assertEquals("CVE-2021-44228", log4j.path("cve_id").asString());
        assertTrue(log4j.path("known_exploited").asBoolean());
        assertEquals(10, log4j.path("cvss_score").asDouble());
        assertEquals("critical", log4j.at("/priority/band").asString());
        assertEquals("log4j-core 2.14.1 is older than 2.15.0", log4j.path("matched_on").asString());
        assertEquals("Upgrade log4j-core to 2.15.0 or later.", log4j.path("fix").asString());
        assertEquals(7.2, items.path(1).path("cvss_score").asDouble(), "the score comes from NVD when the advisory has none");
        var summary = b.get("/vulnerabilities/summary").body();
        assertEquals(1, summary.path("known_exploited").asInt());
        assertEquals(1, b.get("/vulnerabilities?exploited=true").body().path("total").asInt());
        assertEquals("at_risk", b.get("/assets/" + id).text("/status"));

        // An update closes the finding by itself, going back opens it again.
        b.put("/assets/" + id + "/software", software("log4j-core", "2.17.1")).is(200);
        AssetsTest.until(() -> b.get("/vulnerabilities").body().path("total").asInt() == 0);
        b.put("/assets/" + id + "/software", software("log4j-core", "2.14.1")).is(200);
        AssetsTest.until(() -> b.get("/vulnerabilities").body().path("total").asInt() == 1);
        var history = b.get("/vulnerabilities/" + log4j.path("id").asString()).body().path("history");
        assertEquals(3, history.size());
        assertEquals("An affected version is still installed.", history.at("/0/note").asString());
    }

    @Test
    void decisionsNeedReasonsAndTheRightRole() {
        Browser b = owner("Vulns Two"), viewer = member(b, "VIEWER"), analyst = member(b, "ANALYST"), other = owner("Vulns Three");
        var asset = AssetsTest.asset(b, "server", "app-02");
        b.put("/assets/" + asset + "/software", software("lodash", "4.17.20")).is(200);
        AssetsTest.until(() -> b.get("/vulnerabilities").body().path("total").asInt() == 1);
        var id = b.get("/vulnerabilities").text("/items/0/id");
        viewer.patch("/vulnerabilities/" + id, map("status", "in_progress")).is(403);
        other.get("/vulnerabilities/" + id).is(404);
        other.patch("/vulnerabilities/" + id, map("status", "remediated")).is(404);
        assertEquals(0, other.get("/vulnerabilities").body().path("total").asInt());
        analyst.patch("/vulnerabilities/" + id, map("status", "accepted_risk")).is(400);
        analyst.patch("/vulnerabilities/" + id, map("status", "in_progress", "assignee_id", analyst.session.at("/user/id").asString())).is(200);
        assertEquals("Test ANALYST", b.get("/vulnerabilities/" + id).text("/assignee/full_name"));
        analyst.patch("/vulnerabilities/" + id, map("status", "accepted_risk", "note", "Only used in tests")).is(200);
        assertEquals(0, b.get("/vulnerabilities").body().path("total").asInt());
        assertEquals(1, b.get("/vulnerabilities?status=accepted_risk").body().path("total").asInt());
        // The nightly check must not undo a person's decision.
        com.aegisone.platform.Tenant.run(UUID.fromString(b.session.at("/organization/id").asString()), () -> service.assess(UUID.fromString(asset)));
        assertEquals("accepted_risk", b.get("/vulnerabilities/" + id).text("/status"));
    }

    @Test
    void anUnreachableSourceNeverClosesFindings() {
        var b = owner("Vulns Four");
        var asset = AssetsTest.asset(b, "server", "app-03");
        b.put("/assets/" + asset + "/software", software("lodash", "4.17.20")).is(200);
        AssetsTest.until(() -> b.get("/vulnerabilities").body().path("total").asInt() == 1);
        var osv = Stubs.ANSWERS.put("/osv/v1/querybatch", c -> new Stubs.Reply(400, "{}"));
        try {
            org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, () -> com.aegisone.platform.Tenant.run(UUID.fromString(b.session.at("/organization/id").asString()), () -> service.assess(UUID.fromString(asset))));
        } finally { Stubs.ANSWERS.put("/osv/v1/querybatch", osv); }
        assertEquals(1, b.get("/vulnerabilities").body().path("total").asInt());
    }

    @Test
    void aComparisonThatFailedIsNotAGoodResultAndIsRepeated() {
        var b = owner("Vulns Six");
        var asset = AssetsTest.asset(b, "server", "app-04");
        var osv = Stubs.ANSWERS.put("/osv/v1/querybatch", c -> new Stubs.Reply(400, "{}"));
        try {
            Stubs.CALLS.clear();
            b.put("/assets/" + asset + "/software", software("lodash", "4.17.20")).is(200);
            AssetsTest.until(() -> Stubs.CALLS.stream().anyMatch(c -> c.path().contains("querybatch")));
        } finally { Stubs.ANSWERS.put("/osv/v1/querybatch", osv); }
        assertTrue(b.get("/assets/" + asset).body().path("software_checked_at").isNull());
        assertTrue(b.get("/dashboard/security-score").body().at("/factors/vulnerabilities").isNull());
        service.retry();
        assertEquals(1, b.get("/vulnerabilities").body().path("total").asInt());
        assertFalse(b.get("/assets/" + asset).body().path("software_checked_at").isNull());
    }

    @Test
    void softwareListsCanBeImported() {
        var b = owner("Vulns Five");
        var id = AssetsTest.asset(b, "application", "shop");
        var lock = "{\"lockfileVersion\":3,\"packages\":{\"\":{\"version\":\"1.0.0\"},\"node_modules/lodash\":{\"version\":\"4.17.20\"},\"node_modules/a/node_modules/@x/y\":{\"version\":\"2.0.0\"},\"packages/own\":{\"version\":\"1.0.0\"}}}";
        assertEquals(2, b.put("/assets/" + id + "/software", map("filename", "package-lock.json", "content", lock)).is(200).body().path("packages").asInt());
        assertTrue(b.get("/assets/" + id).body().path("software").toString().contains("@x/y"));
        assertEquals(2, b.put("/assets/" + id + "/software", map("filename", "requirements.txt", "content", "Django==4.2.1  # web\nrequests[socks]==2.31.0\nflask>=2\n-r other.txt\n")).is(200).body().path("packages").asInt());
        assertEquals(1, b.put("/assets/" + id + "/software", map("filename", "sbom.json", "content", "{\"bomFormat\":\"CycloneDX\",\"components\":[{\"purl\":\"pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1?type=jar\"}]}")).is(200).body().path("packages").asInt());
        assertTrue(b.get("/assets/" + id).body().path("software").toString().contains("org.apache.logging.log4j:log4j-core"));
        b.put("/assets/" + id + "/software", map("filename", "x.json", "content", "{\"a\":1}")).is(400);
        b.put("/assets/" + id + "/software", map("filename", "x.json", "content", "not json")).is(400);
        b.put("/assets/" + id + "/software", map("items", List.of(map("ecosystem", "made-up", "name", "x", "version", "1")))).is(400);
        assertFalse(b.get("/assets/" + id).body().path("software").isEmpty());
    }
}
