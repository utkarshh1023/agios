package com.aegisone.threatmonitoring;

import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The built-in rules, written by scripts/build_seeds.mjs from the Python code that runs them. */
@Component
class RuleCatalog {
    private final Map<String, Map<String, Object>> rules = new LinkedHashMap<>();

    @SuppressWarnings("unchecked")
    RuleCatalog(JsonMapper json) throws IOException {
        try (var in = new ClassPathResource("detection-rules.json").getInputStream()) { for (var r : (List<Map<String, Object>>) json.readValue(in, List.class)) rules.put((String) r.get("code"), r); }
    }

    Map<String, Map<String, Object>> all() { return rules; }
    Map<String, Object> get(String code) { return rules.get(code); }

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> techniques(List<?> ids) {
        return ids.stream().map(id -> rules.values().stream().flatMap(r -> ((List<Map<String, Object>>) r.get("techniques")).stream()).filter(t -> t.get("id").equals(id)).findFirst().orElse(Map.of("id", id, "name", id))).toList();
    }
}
