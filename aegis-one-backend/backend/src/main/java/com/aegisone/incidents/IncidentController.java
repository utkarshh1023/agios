package com.aegisone.incidents;

import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db.Row;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
class IncidentController {
    static final String SEVERITY = "critical|high|medium|low";

    record Create(@NotBlank @Size(max = 200) String title, @Size(max = 5000) String summary, @NotNull @Pattern(regexp = SEVERITY) String severity, String playbook, UUID alertId) {}
    record Change(@Pattern(regexp = SEVERITY) String severity, String assigneeId) {}
    record Status(@NotNull @Pattern(regexp = "open|investigating|contained|resolved|closed") String status, @Size(max = 2000) String resolution) {}
    record Note(@NotBlank @Size(max = 4000) String body) {}
    record Action(@NotBlank String actionType, @NotBlank String target) {}
    record Decision(String code) {}
    record Done(@Size(max = 1000) String result) {}

    private final IncidentService service;

    IncidentController(IncidentService service) { this.service = service; }

    @GetMapping("/incidents")
    @PreAuthorize("hasAuthority('incidents:read')")
    Map<String, Object> list(@RequestParam(required = false) String q, @RequestParam(required = false) String severity, @RequestParam(required = false) String status, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return service.list(q, severity, status, limit, cursor); }

    @PostMapping("/incidents")
    @PreAuthorize("hasAuthority('incidents:write')")
    @ResponseStatus(HttpStatus.CREATED)
    Row create(@Valid @RequestBody Create b) { return service.create(b.title(), b.summary(), b.severity(), b.playbook(), b.alertId()); }

    @GetMapping("/incidents/{id}")
    @PreAuthorize("hasAuthority('incidents:read')")
    Row get(@PathVariable UUID id) { return service.detail(id); }

    @PatchMapping("/incidents/{id}")
    @PreAuthorize("hasAuthority('incidents:write')")
    Row change(@PathVariable UUID id, @Valid @RequestBody Change b) {
        Row result = null;
        if (b.assigneeId() != null) try { result = service.assign(id, b.assigneeId().isEmpty() ? null : UUID.fromString(b.assigneeId())); } catch (IllegalArgumentException e) { throw ApiException.invalid("The person is not valid."); }
        if (b.severity() != null) result = service.severity(id, b.severity());
        return result == null ? service.detail(id) : result;
    }

    @PatchMapping("/incidents/{id}/status")
    @PreAuthorize("hasAuthority('incidents:write')")
    Row status(@PathVariable UUID id, @Valid @RequestBody Status b) { return service.status(id, b.status(), b.resolution()); }

    @PostMapping("/incidents/{id}/notes")
    @PreAuthorize("hasAuthority('incidents:write')")
    Row note(@PathVariable UUID id, @Valid @RequestBody Note b) { return service.addNote(id, b.body()); }

    @PostMapping("/incidents/{id}/evidence")
    @PreAuthorize("hasAuthority('incidents:write')")
    Row evidence(@PathVariable UUID id, @RequestParam MultipartFile file, @RequestParam(required = false) String description) throws IOException { return service.addEvidence(id, file.getOriginalFilename(), file.getBytes(), description); }

    /** Always a download, never shown by the browser: the file may be hostile. */
    @GetMapping("/evidence/{id}/download")
    @PreAuthorize("hasAuthority('incidents:read')")
    ResponseEntity<byte[]> download(@PathVariable UUID id) {
        var f = service.evidence(id);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(f.filename(), StandardCharsets.UTF_8).build().toString()).body(f.data());
    }

    @PostMapping("/incidents/{id}/actions")
    @PreAuthorize("hasAuthority('incidents:write')")
    Row propose(@PathVariable UUID id, @Valid @RequestBody Action b) { return service.propose(id, b.actionType(), b.target()); }

    @PostMapping("/response-actions/{id}/approve")
    @PreAuthorize("hasAuthority('actions:approve')")
    Row approve(@PathVariable UUID id, @RequestBody Decision b) { return service.decide(id, true, b.code()); }

    @PostMapping("/response-actions/{id}/reject")
    @PreAuthorize("hasAuthority('actions:approve')")
    Row reject(@PathVariable UUID id) { return service.decide(id, false, null); }

    @PostMapping("/response-actions/{id}/complete")
    @PreAuthorize("hasAuthority('incidents:write')")
    Row complete(@PathVariable UUID id, @Valid @RequestBody Done b) { return service.complete(id, b.result()); }

    @GetMapping("/playbooks")
    @PreAuthorize("hasAuthority('incidents:read')")
    List<Map<String, Object>> playbooks() { return IncidentService.PLAYBOOKS; }
}
