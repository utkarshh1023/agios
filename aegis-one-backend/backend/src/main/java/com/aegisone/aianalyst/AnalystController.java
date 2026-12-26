package com.aegisone.aianalyst;

import com.aegisone.platform.Db.Row;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/ai")
class AnalystController {
    record Question(UUID conversationId, @NotBlank @Size(max = 1000) String question) {}
    record Consent(@NotNull Boolean allowed) {}

    private final AnalystService service;

    AnalystController(AnalystService service) { this.service = service; }

    @PostMapping("/chat")
    @PreAuthorize("hasAuthority('ai:use')")
    Map<String, Object> ask(@Valid @RequestBody Question b) { return service.ask(b.conversationId(), b.question()); }

    @GetMapping("/conversations")
    @PreAuthorize("hasAuthority('ai:use')")
    List<Row> conversations() { return service.conversations(); }

    @DeleteMapping("/conversations/{id}")
    @PreAuthorize("hasAuthority('ai:use')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@PathVariable UUID id) { service.delete(id); }

    @GetMapping("/usage")
    @PreAuthorize("hasAuthority('ai:use')")
    Map<String, Object> usage() { return service.usage(); }

    /** Only the owner can decide that records may leave for an outside AI provider. */
    @PutMapping("/consent")
    @PreAuthorize("hasAuthority('org:manage')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void consent(@Valid @RequestBody Consent b) { service.setConsent(b.allowed()); }
}
