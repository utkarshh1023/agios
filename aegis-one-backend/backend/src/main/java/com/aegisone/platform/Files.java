package com.aegisone.platform;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Uploaded files, one folder for each organization, under names nobody can guess or choose. */
@Component
public class Files {
    public record Stored(String key, String sha256) {}

    private final Path root;

    Files(Settings settings) { root = Path.of(settings.storageDir()).toAbsolutePath().normalize().resolve("evidence"); }

    private Path folder() { return root.resolve(Caller.current().organizationId().toString()); }

    /** A harmless version of the name somebody's computer sent. */
    public static String name(String filename) {
        var clean = filename == null ? "" : filename.replaceAll(".*[/\\\\]", "").replaceAll("[\\p{Cntrl}\"<>|:*?]", "_");
        return clean.isBlank() ? "file" : clean.substring(Math.max(0, clean.length() - 200));
    }

    public Stored save(byte[] data) {
        if (data.length == 0) throw ApiException.invalid("Choose a file that is not empty.");
        var key = Crypto.sha256(Crypto.bytes(32));
        try {
            java.nio.file.Files.createDirectories(folder());
            java.nio.file.Files.write(folder().resolve(key), data, StandardOpenOption.CREATE_NEW);
        } catch (IOException e) { throw new UncheckedIOException(e); }
        return new Stored(key, Crypto.sha256(data));
    }

    /** Null when the content is not what was stored. */
    public byte[] load(String key, String sha256) {
        try {
            var data = java.nio.file.Files.readAllBytes(folder().resolve(key));
            return Crypto.sha256(data).equals(sha256) ? data : null;
        } catch (IOException e) { throw ApiException.missing("File"); }
    }
}
