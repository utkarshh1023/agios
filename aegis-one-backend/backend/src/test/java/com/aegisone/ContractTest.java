package com.aegisone;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.yaml.snakeyaml.Yaml;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** contracts/openapi.yaml and the running service describe the same endpoints with the same permissions. */
class ContractTest extends ApiTest {
    @Autowired RequestMappingHandlerMapping mappings;

    @Test
    @SuppressWarnings("unchecked")
    void theContractIsTheService() throws IOException {
        var written = new TreeSet<String>();
        var paths = (Map<String, Map<String, Object>>) ((Map<String, Object>) new Yaml().load(Files.readString(Path.of("../contracts/openapi.yaml")))).get("paths");
        paths.forEach((path, item) -> item.forEach((method, o) -> { if (List.of("get", "post", "put", "patch", "delete").contains(method)) written.add(method.toUpperCase() + " " + path.replaceAll("\\{\\w+}", "{}") + " " + ((Map<String, Object>) o).getOrDefault("x-permission", "")); }));
        var real = new TreeSet<String>();
        mappings.getHandlerMethods().forEach((info, handler) -> {
            if (!handler.getBeanType().getName().startsWith("com.aegisone")) return;
            var need = handler.getMethodAnnotation(PreAuthorize.class);
            if (need == null) need = handler.getBeanType().getAnnotation(PreAuthorize.class);
            var permission = need == null ? "" : need.value().replaceAll(".*'(.*)'.*", "$1");
            for (var path : info.getPatternValues()) if (path.startsWith("/api/v1")) for (var method : info.getMethodsCondition().getMethods()) real.add(method + " " + path.substring(7).replaceAll("\\{\\w+}", "{}") + " " + permission);
        });
        assertEquals(String.join("\n", real), String.join("\n", written));
    }

    @Test
    void theErrorsHaveOneShape() {
        var b = owner("Contract One");
        for (var a : List.of(b.get("/assets/not-an-id"), b.get("/nothing-here"), b.post("/assets", "{broken"), b.call("DELETE", "/assets", null), b.get("/assets?limit=many"), new Browser().get("/assets"))) {
            assertEquals("application/problem+json", a.raw().headers().firstValue("Content-Type").orElse("").replaceAll(";.*", ""), a.raw().body());
            for (var field : List.of("status", "code", "detail", "request_id")) assertEquals(true, a.body().has(field), a.raw().body());
            assertEquals(true, a.status() >= 400 && a.status() < 500, a.raw().body());
        }
    }
}
