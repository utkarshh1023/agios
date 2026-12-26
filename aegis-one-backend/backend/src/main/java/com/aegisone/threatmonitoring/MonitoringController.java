package com.aegisone.threatmonitoring;

import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db.Row;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
class MonitoringController {
    static final String KIND = "linux|windows|json|app|wazuh";

    record AlertChange(@NotNull @Pattern(regexp = "open|acknowledged|resolved|false_positive") String status, @Size(max = 2000) String reason) {}
    record RuleChange(Boolean enabled, Map<String, Integer> parameters) {}
    record Exception_(@NotNull @Pattern(regexp = "source_ip|username|host") String field, @NotBlank @Size(max = 255) String value, @NotBlank @Size(max = 500) String reason) {}
    record Source(@NotBlank @Size(max = 100) String name, @NotNull @Pattern(regexp = KIND) String kind, @Size(max = 64) String timezone) {}
    record Switch(@NotNull Boolean isActive) {}
    record Batch(@NotNull List<Object> records) {}

    private final MonitoringService monitoring;
    private final AlertService alerts;

    MonitoringController(MonitoringService monitoring, AlertService alerts) { this.monitoring = monitoring; this.alerts = alerts; }

    @PostMapping("/ingest/{kind}")
    @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, Object> ingest(@PathVariable @Pattern(regexp = KIND) String kind, @RequestHeader(name = "X-API-Key", required = false) String key, @RequestBody Batch body, HttpServletRequest request) {
        if (request.getContentLengthLong() > 12 * 1024 * 1024) throw new ApiException(413, "too_large", "A batch can be up to 12 MB.");
        return Map.of("queued", monitoring.ingest(key, kind, body.records()));
    }

    @GetMapping("/alerts")
    @PreAuthorize("hasAuthority('alerts:read')")
    Map<String, Object> alerts(@RequestParam(required = false) String q, @RequestParam(required = false) String severity, @RequestParam(required = false) String status, @RequestParam(required = false) String origin, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return alerts.list(q, severity, status, origin, limit, cursor); }

    @GetMapping("/alerts/{id}")
    @PreAuthorize("hasAuthority('alerts:read')")
    Row alert(@PathVariable UUID id) { return alerts.detail(id); }

    @PatchMapping("/alerts/{id}")
    @PreAuthorize("hasAuthority('alerts:write')")
    Row change(@PathVariable UUID id, @Valid @RequestBody AlertChange b) { return alerts.change(id, b.status(), b.reason()); }

    @GetMapping("/events")
    @PreAuthorize("hasAuthority('events:read')")
    Map<String, Object> events(@RequestParam(required = false) String q, @RequestParam(required = false) String category, @RequestParam(required = false) String outcome, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return monitoring.events(q, category, outcome, limit, cursor); }

    @GetMapping("/detection-rules")
    @PreAuthorize("hasAuthority('rules:read')")
    List<Map<String, Object>> rules() { return monitoring.rules(); }

    @PatchMapping("/detection-rules/{code}")
    @PreAuthorize("hasAuthority('rules:write')")
    Map<String, Object> changeRule(@PathVariable String code, @RequestBody RuleChange b) { return monitoring.changeRule(code, b.enabled(), b.parameters()); }

    @GetMapping("/detection-suppressions")
    @PreAuthorize("hasAuthority('rules:read')")
    List<Row> suppressions() { return monitoring.suppressions(); }

    @PostMapping("/detection-rules/{code}/suppressions")
    @PreAuthorize("hasAuthority('rules:write')")
    @ResponseStatus(HttpStatus.CREATED)
    Row suppress(@PathVariable String code, @Valid @RequestBody Exception_ b) { return monitoring.suppress(code, b.field(), b.value(), b.reason()); }

    @DeleteMapping("/detection-suppressions/{id}")
    @PreAuthorize("hasAuthority('rules:write')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void unsuppress(@PathVariable UUID id) { monitoring.unsuppress(id); }

    @GetMapping("/models")
    @PreAuthorize("hasAuthority('rules:read')")
    List<Row> models() { return monitoring.models(); }

    @GetMapping("/log-sources")
    @PreAuthorize("hasAuthority('sources:manage')")
    List<Row> sources() { return monitoring.sources(); }

    @PostMapping("/log-sources")
    @PreAuthorize("hasAuthority('sources:manage')")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> addSource(@Valid @RequestBody Source b) { return monitoring.addSource(b.name(), b.kind(), b.timezone() == null ? "UTC" : b.timezone()); }

    @PostMapping("/log-sources/{id}/rotate-key")
    @PreAuthorize("hasAuthority('sources:manage')")
    Map<String, Object> replaceKey(@PathVariable UUID id) { return monitoring.replaceKey(id); }

    @PatchMapping("/log-sources/{id}")
    @PreAuthorize("hasAuthority('sources:manage')")
    void switchSource(@PathVariable UUID id, @Valid @RequestBody Switch b) { monitoring.switchSource(id, b.isActive()); }
}
