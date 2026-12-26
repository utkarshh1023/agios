package com.aegisone;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Rules about the code itself, which a review could miss. */
class StructureTest {
    private static List<Path> sources() throws IOException { try (var s = Files.walk(Path.of("src/main/java"))) { return s.filter(p -> p.toString().endsWith(".java")).toList(); } }
    private static List<String> with(String text) throws IOException {
        var found = new java.util.ArrayList<String>();
        for (var p : sources()) if (Files.readString(p).contains(text)) found.add(p.getFileName().toString());
        return found;
    }

    @Test
    void onlyOneClassChoosesTheOrganizationOfATransaction() throws IOException { assertEquals(List.of("TenantTransactionManager.java"), with("set_config")); }

    @Test
    void controllersHoldNoSqlAndNoTransactions() throws IOException {
        for (var p : sources()) if (p.toString().endsWith("Controller.java") && !p.toString().endsWith("HealthController.java")) {
            var text = Files.readString(p);
            for (var word : List.of("SELECT ", "UPDATE ", "INSERT ", "@Transactional", "platform.Db;")) assertEquals(false, text.contains(word), p + " contains " + word);
        }
    }

    @Test
    void everyControllerMethodSaysWhoMayCallIt() throws IOException {
        // Open to every signed-in person, or to nobody signed in at all. Each other one needs a permission.
        var free = List.of("AuthController.java", "NotificationController.java", "SearchController.java", "HealthController.java");
        for (var p : sources()) if (p.toString().endsWith("Controller.java") && !free.contains(p.getFileName().toString())) {
            var text = Files.readString(p);
            var parts = text.split("@(Get|Post|Put|Patch|Delete)Mapping");
            if (parts[0].contains("@PreAuthorize")) continue; // for the whole class
            for (int i = 1; i < parts.length; i++) if (!parts[i].substring(0, parts[i].indexOf('{', parts[i].indexOf(")\n") < 0 ? 0 : parts[i].indexOf(")\n"))).contains("@PreAuthorize") && !parts[i].startsWith("(\"/ingest") && !parts[i].startsWith("(\"/organizations"))
                throw new AssertionError(p.getFileName() + ": " + parts[i].lines().limit(3).toList());
        }
    }
}
