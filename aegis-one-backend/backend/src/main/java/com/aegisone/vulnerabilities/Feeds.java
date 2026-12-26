package com.aegisone.vulnerabilities;

import com.aegisone.platform.Settings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Public sources: OSV (which packages are affected), NVD (scores), CISA KEV (what is being exploited), EPSS (how likely that is). */
@Component
class Feeds {
    static class Unavailable extends RuntimeException { Unavailable(String message, Throwable cause) { super(message, cause); } }

    private static final Logger log = LoggerFactory.getLogger(Feeds.class);
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NORMAL).build();
    private final Settings.Feeds settings;
    private final JsonMapper json;

    Feeds(Settings settings, JsonMapper json) { this.settings = settings.feeds(); this.json = json; }

    private JsonNode send(HttpRequest.Builder request) {
        var r = request.timeout(Duration.ofSeconds(60)).header("User-Agent", "AEGIS-ONE").build();
        for (int attempt = 0; ; attempt++) {
            try {
                var answer = http.send(r, HttpResponse.BodyHandlers.ofString());
                if (answer.statusCode() == 200) return json.readTree(answer.body());
                if (answer.statusCode() == 404) return json.nullNode();
                if (attempt == 2 || answer.statusCode() < 500 && answer.statusCode() != 429) throw new Unavailable(r.uri().getHost() + " answered " + answer.statusCode(), null);
            } catch (IOException e) {
                if (attempt == 2) throw new Unavailable(r.uri().getHost() + " could not be reached", e);
            } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new Unavailable("interrupted", e); }
            log.info("{} did not answer properly, trying again", r.uri().getHost());
            try { Thread.sleep(500L << attempt * 2); } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new Unavailable("interrupted", e); }
        }
    }

    record Package(String ecosystem, String name, String version) {}

    /** The ids of all known vulnerabilities for each package, in the same order. */
    List<List<String>> query(List<Package> packages) {
        var all = new java.util.ArrayList<List<String>>();
        for (int from = 0; from < packages.size(); from += 500) {
            var part = packages.subList(from, Math.min(packages.size(), from + 500));
            var body = Map.of("queries", part.stream().map(p -> Map.of("package", Map.of("ecosystem", p.ecosystem(), "name", p.name()), "version", p.version())).toList());
            var results = send(HttpRequest.newBuilder(URI.create(settings.osv() + "/v1/querybatch")).header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)))).path("results");
            if (results.size() != part.size()) throw new Unavailable("OSV sent an incomplete answer", null);
            for (var r : results) { var ids = new java.util.ArrayList<String>(); r.path("vulns").forEach(v -> ids.add(v.path("id").asString())); all.add(ids); }
        }
        return all;
    }

    JsonNode advisory(String id) { return send(HttpRequest.newBuilder(URI.create(settings.osv() + "/v1/vulns/" + java.net.URLEncoder.encode(id, java.nio.charset.StandardCharsets.UTF_8)))); }

    JsonNode nvd(String cve) {
        var r = HttpRequest.newBuilder(URI.create(settings.nvd() + "/rest/json/cves/2.0?cveId=" + cve));
        if (!settings.nvdKey().isEmpty()) r.header("apiKey", settings.nvdKey());
        return send(r).path("vulnerabilities").path(0).path("cve");
    }

    /** NVD allows 5 requests in 30 seconds, or 50 with a key. */
    long nvdPauseMillis() { return settings.nvd().startsWith("http://localhost") ? 0 : settings.nvdKey().isEmpty() ? 6500 : 700; }

    Map<String, LocalDate> exploited() {
        var found = new HashMap<String, LocalDate>();
        send(HttpRequest.newBuilder(URI.create(settings.kev()))).path("vulnerabilities").forEach(v -> found.put(v.path("cveID").asString(), LocalDate.parse(v.path("dateAdded").asString())));
        return found;
    }

    Map<String, Double> likelihood(List<String> cves) {
        var found = new HashMap<String, Double>();
        for (int from = 0; from < cves.size(); from += 80)
            send(HttpRequest.newBuilder(URI.create(settings.epss() + "/data/v1/epss?cve=" + String.join(",", cves.subList(from, Math.min(cves.size(), from + 80)))))).path("data").forEach(d -> found.put(d.path("cve").asString(), Double.valueOf(d.path("epss").asString("0"))));
        return found;
    }
}
