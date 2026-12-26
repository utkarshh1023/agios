package com.aegisone.organizations;

import com.aegisone.platform.Caller;
import com.aegisone.platform.Tenant;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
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
@RequestMapping("/api/v1")
class OrganizationController {
    static final String ROLE = "OWNER|SECURITY_ADMIN|ANALYST|VIEWER";

    record Name(@NotBlank @Size(max = 160) String name) {}
    record MemberChange(@Pattern(regexp = ROLE) String role, @Pattern(regexp = "active|suspended") String status) {}
    record Invite(@NotBlank @Email @Size(max = 254) String email, @NotNull @Pattern(regexp = ROLE) String role) {}

    private final OrganizationService service;

    OrganizationController(OrganizationService service) { this.service = service; }

    @PostMapping("/organizations")
    @ResponseStatus(HttpStatus.CREATED)
    OrganizationService.View create(@Valid @RequestBody Name body) {
        var user = Caller.current().userId();
        var id = UUID.randomUUID();
        return Tenant.as(id, user, () -> OrganizationService.View.of(service.create(id, body.name(), user)));
    }

    @GetMapping("/organization")
    @PreAuthorize("hasAuthority('org:read')")
    OrganizationService.View current() { return service.current(); }

    @PatchMapping("/organization")
    @PreAuthorize("hasAuthority('org:manage')")
    OrganizationService.View rename(@Valid @RequestBody Name body) { return service.rename(body.name()); }

    @GetMapping("/organization/members")
    @PreAuthorize("hasAuthority('members:read')")
    Map<String, Object> members(@RequestParam(required = false) Integer limit, @RequestParam(required = false) String cursor) { return service.members(limit, cursor); }

    @PatchMapping("/organization/members/{id}")
    @PreAuthorize("hasAuthority('members:manage')")
    void change(@PathVariable UUID id, @Valid @RequestBody MemberChange body) { service.change(id, body.role(), body.status()); }

    @DeleteMapping("/organization/members/{id}")
    @PreAuthorize("hasAuthority('members:manage')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void remove(@PathVariable UUID id) { service.remove(id); }

    @GetMapping("/organization/invitations")
    @PreAuthorize("hasAuthority('members:read')")
    List<Map<String, Object>> invitations() { return service.invitations(); }

    @PostMapping("/organization/invitations")
    @PreAuthorize("hasAuthority('members:manage')")
    @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> invite(@Valid @RequestBody Invite body) { return service.invite(body.email(), body.role()); }

    @DeleteMapping("/organization/invitations/{id}")
    @PreAuthorize("hasAuthority('members:manage')")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void cancel(@PathVariable UUID id) { service.cancelInvitation(id); }
}
