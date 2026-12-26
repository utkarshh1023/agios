package com.aegisone.assets;

import com.aegisone.platform.ApiException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Reads the files that say what is installed: package-lock.json, requirements.txt and CycloneDX SBOMs. */
final class Software {
    record Item(String ecosystem, String name, String version) {}

    static final int MAX = 5000;
    /** Names as OSV writes them. */
    static final Set<String> ECOSYSTEMS = Set.of("npm", "PyPI", "Maven", "Go", "crates.io", "NuGet", "RubyGems", "Packagist", "Debian:12", "Debian:13", "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Alpine:v3.20", "Alpine:v3.21");
    private static final Map<String, String> PURL = Map.of("npm", "npm", "pypi", "PyPI", "maven", "Maven", "golang", "Go", "cargo", "crates.io", "nuget", "NuGet", "gem", "RubyGems", "composer", "Packagist");
    private static final Pattern REQUIREMENT = Pattern.compile("^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\[[^]]*])?\\s*===?\\s*([A-Za-z0-9.!+_-]+)");

    private Software() {}

    static List<Item> read(String filename, String content, JsonMapper json) {
        var found = new LinkedHashSet<Item>();
        try {
            if (filename.toLowerCase().endsWith(".txt")) {
                for (var line : content.lines().toList()) { var m = REQUIREMENT.matcher(line.strip()); if (m.find()) found.add(new Item("PyPI", m.group(1).toLowerCase().replaceAll("[-_.]+", "-"), m.group(2))); }
            } else {
                var root = json.readTree(content);
                if (root.has("lockfileVersion")) packageLock(root, found);
                else if ("CycloneDX".equals(root.path("bomFormat").asString(""))) root.path("components").forEach(c -> purl(c.path("purl").asString(""), found));
                else throw ApiException.invalid("This file is not a package-lock.json, requirements.txt or CycloneDX SBOM.");
            }
        } catch (JacksonException e) { throw ApiException.invalid("The file could not be read as JSON."); }
        if (found.isEmpty()) throw ApiException.invalid("No packages with exact versions were found in this file.");
        if (found.size() > MAX) throw ApiException.invalid("The file lists more than " + MAX + " packages.");
        return List.copyOf(found);
    }

    private static void packageLock(JsonNode root, Set<Item> found) {
        root.path("packages").properties().forEach(e -> {
            int at = e.getKey().lastIndexOf("node_modules/");
            var version = e.getValue().path("version").asString("");
            if (at >= 0 && !version.isEmpty() && !e.getValue().path("link").asBoolean(false)) found.add(new Item("npm", e.getKey().substring(at + 13), version));
        });
    }

    /** pkg:type/namespace/name@version?qualifiers */
    private static void purl(String text, Set<Item> found) {
        var m = Pattern.compile("^pkg:([a-z]+)/([^@?#]+)@([^?#]+)").matcher(text);
        if (!m.find() || !PURL.containsKey(m.group(1))) return;
        var name = URLDecoder.decode(m.group(2), StandardCharsets.UTF_8);
        if (m.group(1).equals("maven")) name = name.replaceFirst("/([^/]+)$", ":$1");
        found.add(new Item(PURL.get(m.group(1)), name, URLDecoder.decode(m.group(3).replace("+", "%2B"), StandardCharsets.UTF_8)));
    }
}
