package com.aegisone.platform;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Everything configurable. A missing or weak secret stops the start instead of being replaced by a default. */
@ConfigurationProperties("aegis")
public record Settings(String jwtSecret, String encryptionKey, String scanSigningKey, String cloudSigningKey, String internalToken, String publicUrl, boolean cookieSecure,
                       boolean requireAdminMfa, String redisUrl, int shards, String analystUrl, String storageDir, int loginLimit, int apiLimit,
                       int eventDays, boolean jobs, String dnsUrl, Mail mail, Feeds feeds) {

    public record Mail(String host, int port, String username, String password, String from, boolean tls) {}

    public record Feeds(String osv, String nvd, String kev, String epss, String nvdKey) {}

    public Settings {
        strong("JWT_SECRET", jwtSecret);
        strong("ENCRYPTION_KEY", encryptionKey);
        strong("SCAN_SIGNING_KEY", scanSigningKey);
        strong("CLOUD_SIGNING_KEY", cloudSigningKey);
        strong("INTERNAL_TOKEN", internalToken);
    }

    private static void strong(String name, String value) {
        if (value == null || value.length() < 32) throw new IllegalArgumentException(name + " must have at least 32 characters");
    }
}
