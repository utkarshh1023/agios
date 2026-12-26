package com.aegisone.reports;

import com.aegisone.platform.Db.Row;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/reports")
class ReportController {
    record Create(@NotNull @Pattern(regexp = "executive|vulnerability|incident|cloud|compliance") String kind, UUID incidentId) {}

    private final ReportService service;

    ReportController(ReportService service) { this.service = service; }

    @GetMapping
    @PreAuthorize("hasAuthority('reports:read')")
    Map<String, Object> list(@RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return service.list(limit, cursor); }

    @PostMapping
    @PreAuthorize("hasAuthority('reports:create')")
    @ResponseStatus(HttpStatus.CREATED)
    Row create(@Valid @RequestBody Create b) { return service.create(b.kind(), b.incidentId()); }

    @GetMapping("/{id}/content")
    @PreAuthorize("hasAuthority('reports:read')")
    Object content(@PathVariable UUID id) { return service.content(id); }
}
