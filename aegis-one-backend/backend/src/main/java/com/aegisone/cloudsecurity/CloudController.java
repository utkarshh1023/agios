package com.aegisone.cloudsecurity;

import com.aegisone.platform.Db.Row;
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
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/cloud")
class CloudController {
    record Account(@NotBlank @Size(max = 120) String displayName, @NotBlank @Size(max = 200) String roleArn, @Size(min = 1, max = 20) List<@NotNull @Pattern(regexp = "[a-z]{2}(-[a-z]+)+-\\d") String> regions) {}
    record Decision(@NotNull @Pattern(regexp = "open|accepted") String status) {}

    private final CloudService service;

    CloudController(CloudService service) { this.service = service; }

    @GetMapping("/accounts")
    @PreAuthorize("hasAuthority('cloud:read')")
    List<Row> accounts() { return service.accounts(); }

    @PostMapping("/accounts")
    @PreAuthorize("hasAuthority('cloud:manage')")
    @ResponseStatus(HttpStatus.CREATED)
    Row add(@Valid @RequestBody Account b) { return service.add(b.displayName(), b.roleArn(), b.regions() == null ? List.of("ap-south-1") : b.regions()); }

    @PostMapping("/accounts/{id}/assess")
    @PreAuthorize("hasAuthority('cloud:manage')")
    @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, Object> assess(@PathVariable UUID id) { return service.assess(id); }

    @DeleteMapping("/accounts/{id}")
    @PreAuthorize("hasAuthority('cloud:manage')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void remove(@PathVariable UUID id) { service.remove(id); }

    @GetMapping("/checks")
    @PreAuthorize("hasAuthority('cloud:read')")
    List<Map<String, Object>> checks() { return service.checks(); }

    @GetMapping("/findings")
    @PreAuthorize("hasAuthority('cloud:read')")
    Map<String, Object> findings(@RequestParam(required = false) String severity, @RequestParam(required = false) String status, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return service.findings(severity, status, limit, cursor); }

    @PatchMapping("/findings/{id}")
    @PreAuthorize("hasAuthority('cloud:manage')")
    Row decide(@PathVariable UUID id, @Valid @RequestBody Decision b) { return service.decide(id, b.status()); }

    @GetMapping("/resources")
    @PreAuthorize("hasAuthority('cloud:read')")
    Map<String, Object> resources(@RequestParam(required = false) String q, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return service.resources(q, limit, cursor); }
}
