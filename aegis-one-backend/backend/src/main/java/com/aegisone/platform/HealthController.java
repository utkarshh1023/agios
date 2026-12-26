package com.aegisone.platform;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** For load balancers. Says whether, never why: the reason is in the log. */
@RestController
class HealthController {
    private final Jobs jobs;
    private final Db db;
    private final Redis redis;

    HealthController(Jobs jobs, Db db, Redis redis) { this.jobs = jobs; this.db = db; this.redis = redis; }

    @GetMapping("/api/v1/health/live")
    Map<String, String> live() { return Map.of("status", "ok"); }

    @GetMapping("/api/v1/health/ready")
    ResponseEntity<Map<String, String>> ready() {
        try {
            jobs.transaction(() -> db.one("SELECT 1 AS ok"));
            redis.call("PING");
            return ResponseEntity.ok(Map.of("status", "ok"));
        } catch (RuntimeException e) {
            org.slf4j.LoggerFactory.getLogger(HealthController.class).warn("not ready: {}", e.getMessage());
            return ResponseEntity.status(503).body(Map.of("status", "unavailable"));
        }
    }
}
