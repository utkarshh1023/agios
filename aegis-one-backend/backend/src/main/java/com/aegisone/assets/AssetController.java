package com.aegisone.assets;

import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db.Row;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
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
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
class AssetController {
    static final String USE = "production|staging|development|other";

    record Create(@NotNull @Pattern(regexp = "domain|ip|server|application|database|storage|cloud_resource") String kind, @NotBlank @Size(max = 255) String name, @Pattern(regexp = USE) String environment,
                  @Min(1) @Max(5) Integer criticality, @Min(1) @Max(5) Integer businessImpact, String ownerId) {}
    record Change(@Min(1) @Max(5) Integer criticality, @Min(1) @Max(5) Integer businessImpact, @Pattern(regexp = USE) String environment, @Size(max = 50) List<@Min(1) @Max(65535) Integer> expectedPorts, @Size(max = 20) List<@NotBlank @Size(max = 40) String> tags, String ownerId) {}
    record Item(@NotBlank String ecosystem, @NotBlank @Size(max = 255) String name, @NotBlank @Size(max = 100) String version) {}
    record SoftwareList(@Size(max = Software.MAX) List<@Valid Item> items, @Size(max = 200) String filename, String content) {}
    record Link(@NotNull UUID toAssetId, @NotNull @Pattern(regexp = "has_access_to|connects_to|depends_on|owns|can_access") String relation, @Pattern(regexp = "excessive_permission|public_exposure|weak_access_control|misconfiguration") String weakness, @Size(max = 500) String note, @Size(max = 500) String fix) {}
    record Quiet(@NotNull Boolean enabled, @NotNull @Min(0) @Max(23) Integer startHour, @NotNull @Min(0) @Max(23) Integer endHour, @NotBlank @Size(max = 60) String timezone) {}
    record Domain(@NotBlank @Size(max = 253) String scopeValue) {}

    private final AssetService assets;
    private final ScanService scans;

    AssetController(AssetService assets, ScanService scans) { this.assets = assets; this.scans = scans; }

    private static UUID id(String text) {
        try { return text == null || text.isEmpty() ? null : UUID.fromString(text); } catch (IllegalArgumentException e) { throw ApiException.invalid("The person is not valid."); }
    }

    @GetMapping("/assets")
    @PreAuthorize("hasAuthority('assets:read')")
    Map<String, Object> list(@RequestParam(required = false) String q, @RequestParam(required = false) String kind, @RequestParam(required = false) String status, @RequestParam(required = false) Boolean exposed, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) {
        return assets.list(q, kind, status, exposed, limit, cursor);
    }

    @PostMapping("/assets")
    @PreAuthorize("hasAuthority('assets:write')")
    @ResponseStatus(HttpStatus.CREATED)
    Row create(@Valid @RequestBody Create b) { return assets.create(b.kind(), b.name(), b.environment() == null ? "production" : b.environment(), b.criticality() == null ? 3 : b.criticality(), b.businessImpact() == null ? 3 : b.businessImpact(), id(b.ownerId())); }

    @GetMapping("/assets/{id}")
    @PreAuthorize("hasAuthority('assets:read')")
    Row get(@PathVariable UUID id) { return assets.detail(id); }

    @PatchMapping("/assets/{id}")
    @PreAuthorize("hasAuthority('assets:write')")
    Row change(@PathVariable UUID id, @Valid @RequestBody Change b) {
        if (b.ownerId() != null) assets.own(id, id(b.ownerId()));
        return assets.change(id, b.criticality(), b.businessImpact(), b.expectedPorts(), b.environment(), b.tags());
    }

    @DeleteMapping("/assets/{id}")
    @PreAuthorize("hasAuthority('assets:write')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void remove(@PathVariable UUID id) { assets.remove(id); }

    @PutMapping("/assets/{id}/software")
    @PreAuthorize("hasAuthority('assets:write')")
    Map<String, Object> software(@PathVariable UUID id, @Valid @RequestBody SoftwareList b) {
        if (b.content() != null) return assets.importSoftware(id, b.filename(), b.content());
        var items = b.items() == null ? List.<Item>of() : b.items();
        for (var i : items) if (!Software.ECOSYSTEMS.contains(i.ecosystem())) throw ApiException.invalid("Unknown package source: " + i.ecosystem());
        return assets.software(id, items.stream().map(i -> new Software.Item(i.ecosystem(), i.name().strip(), i.version().strip())).toList(), "manual");
    }

    @PostMapping("/assets/{id}/links")
    @PreAuthorize("hasAuthority('assets:write')")
    Row link(@PathVariable UUID id, @Valid @RequestBody Link b) { return assets.link(id, b.toAssetId(), b.relation(), b.weakness(), b.note(), b.fix()); }

    @DeleteMapping("/asset-links/{id}")
    @PreAuthorize("hasAuthority('assets:write')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void unlink(@PathVariable UUID id) { assets.unlink(id); }

    @PostMapping("/assets/{id}/scan")
    @PreAuthorize("hasAuthority('scans:run')")
    @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, Object> scan(@PathVariable UUID id) { return scans.scan(id); }

    @GetMapping("/scan-authorizations")
    @PreAuthorize("hasAuthority('assets:read')")
    List<Row> proofs() { return scans.proofs(); }

    @PostMapping("/scan-authorizations")
    @PreAuthorize("hasAuthority('domains:manage')")
    @ResponseStatus(HttpStatus.CREATED)
    Row addDomain(@Valid @RequestBody Domain b) { return scans.addDomain(b.scopeValue()); }

    @PostMapping("/scan-authorizations/{id}/verify")
    @PreAuthorize("hasAuthority('domains:manage')")
    Row verify(@PathVariable UUID id) { return scans.verify(id); }

    @GetMapping("/scan-quiet-hours")
    @PreAuthorize("hasAuthority('assets:read')")
    ScanService.QuietHours quietHours() { return scans.quietHours(); }

    @PutMapping("/scan-quiet-hours")
    @PreAuthorize("hasAuthority('domains:manage')")
    ScanService.QuietHours setQuietHours(@Valid @RequestBody Quiet b) { return scans.setQuietHours(new ScanService.QuietHours(b.enabled(), b.startHour(), b.endHour(), b.timezone())); }

    @DeleteMapping("/scan-authorizations/{id}")
    @PreAuthorize("hasAuthority('domains:manage')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void revoke(@PathVariable UUID id) { scans.revoke(id); }
}
