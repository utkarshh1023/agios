package com.aegisone.audit;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/audit-logs")
@PreAuthorize("hasAuthority('audit:read')")
class AuditController {
    private final Audit audit;

    AuditController(Audit audit) { this.audit = audit; }

    @GetMapping
    Map<String, Object> list(@RequestParam(required = false) String q, @RequestParam(required = false) String outcome, @RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) {
        return audit.list(q, outcome, limit, cursor);
    }

    @PostMapping("/verify")
    Map<String, Object> verify() { return audit.verify(); }
}
