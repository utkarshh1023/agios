package com.aegisone.compliance;

import com.aegisone.platform.Db.Row;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/compliance")
class ComplianceController {
    record Review(@NotNull @Pattern(regexp = "met|not_met|not_applicable") String result, @NotBlank @Size(max = 2000) String note) {}

    private final ComplianceService service;

    ComplianceController(ComplianceService service) { this.service = service; }

    @GetMapping("/frameworks")
    @PreAuthorize("hasAuthority('compliance:read')")
    List<Row> frameworks() { return service.frameworks(); }

    @GetMapping("/controls")
    @PreAuthorize("hasAuthority('compliance:read')")
    List<Row> controls(@RequestParam(required = false) String framework, @RequestParam(required = false) String status) { return service.controls(framework, status); }

    @PutMapping("/controls/{id}/review")
    @PreAuthorize("hasAuthority('compliance:write')")
    Row review(@PathVariable UUID id, @Valid @RequestBody Review b) { return service.review(id, b.result(), b.note()); }

    @PostMapping("/controls/{id}/evidence")
    @PreAuthorize("hasAuthority('compliance:write')")
    Row evidence(@PathVariable UUID id, @RequestParam MultipartFile file) throws IOException { return service.addEvidence(id, file.getOriginalFilename(), file.getBytes()); }

    @GetMapping("/evidence/{id}/download")
    @PreAuthorize("hasAuthority('compliance:read')")
    ResponseEntity<byte[]> download(@PathVariable UUID id) {
        var f = service.evidence(id);
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(f.filename(), StandardCharsets.UTF_8).build().toString()).body(f.data());
    }
}
