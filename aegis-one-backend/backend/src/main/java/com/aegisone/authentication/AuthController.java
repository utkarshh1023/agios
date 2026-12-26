package com.aegisone.authentication;

import com.aegisone.platform.ApiException;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Settings;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
class AuthController {
    record Register(@NotBlank @Email @Size(max = 254) String email, @NotBlank @Size(max = 120) String fullName, @NotNull @Size(min = 12, max = 256) String password, @NotBlank @Size(max = 160) String organizationName) {}
    record Login(@NotBlank @Size(max = 254) String email, @NotNull @Size(max = 256) String password) {}
    record Mfa(@NotBlank String mfaToken, @NotBlank @Size(max = 20) String code) {}
    record Token(@NotBlank @Size(max = 200) String token) {}
    record Address(@NotBlank @Email @Size(max = 254) String email) {}
    record Reset(@NotBlank @Size(max = 200) String token, @NotNull @Size(min = 12, max = 256) String password) {}
    record Switch(@NotNull UUID organizationId) {}
    record Join(@NotBlank @Size(max = 200) String token, @Size(max = 120) String fullName, @Size(max = 256) String password) {}
    record NewPassword(@NotNull @Size(max = 256) String currentPassword, @NotNull @Size(min = 12, max = 256) String newPassword) {}
    record Password(@NotNull @Size(max = 256) String currentPassword) {}
    record Code(@NotBlank @Size(max = 20) String code) {}
    record PasswordAndCode(@NotNull @Size(max = 256) String currentPassword, @NotBlank @Size(max = 20) String code) {}

    private final AuthService service;
    private final Settings settings;

    AuthController(AuthService service, Settings settings) { this.service = service; this.settings = settings; }

    private static String clean(String email) { return email.strip().toLowerCase(); }

    private ResponseCookie cookie(String name, String value, boolean hidden, String path, Duration life) {
        return ResponseCookie.from(name, value).httpOnly(hidden).secure(settings.cookieSecure()).sameSite("Strict").path(path).maxAge(life).build();
    }

    private ResponseEntity<Object> signedIn(AuthService.Opened o) {
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie("aegis_refresh", o.refreshToken(), true, "/api/v1/auth", AuthService.SESSION).toString())
            .header(HttpHeaders.SET_COOKIE, cookie("aegis_csrf", Crypto.token(), false, "/", AuthService.SESSION).toString()).body(o.body());
    }

    /** The cookie travels by itself, the header does not: only our own pages can send both. */
    private static void sameSite(String cookie, String header) {
        if (cookie == null || !Crypto.same(cookie, header)) throw ApiException.forbidden("The request did not come from AEGIS ONE.");
    }

    @PostMapping("/auth/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void register(@Valid @RequestBody Register b, HttpServletRequest r) { service.register(clean(b.email()), b.fullName(), b.password(), b.organizationName(), r.getRemoteAddr()); }

    @PostMapping("/auth/verify-email")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void verifyEmail(@Valid @RequestBody Token b) { service.verifyEmail(b.token()); }

    @PostMapping("/auth/login")
    ResponseEntity<Object> login(@Valid @RequestBody Login b, HttpServletRequest r) {
        var result = service.login(clean(b.email()), b.password(), r.getRemoteAddr(), r.getHeader("User-Agent"));
        return result instanceof AuthService.Opened o ? signedIn(o) : ResponseEntity.accepted().body(result);
    }

    @PostMapping("/auth/mfa/verify")
    ResponseEntity<Object> mfa(@Valid @RequestBody Mfa b, HttpServletRequest r) { return signedIn(service.verifyMfa(b.mfaToken(), b.code().strip(), r.getRemoteAddr(), r.getHeader("User-Agent"))); }

    @PostMapping("/auth/refresh")
    ResponseEntity<Object> refresh(@CookieValue(name = "aegis_refresh", required = false) String token, @CookieValue(name = "aegis_csrf", required = false) String cookie, @RequestHeader(name = "X-CSRF-Token", required = false) String header, HttpServletRequest r) {
        sameSite(cookie, header);
        if (token == null) throw ApiException.unauthorized("Sign in again.");
        return signedIn(service.refresh(token, r.getRemoteAddr(), r.getHeader("User-Agent")));
    }

    @PostMapping("/auth/logout")
    ResponseEntity<Object> logout(@CookieValue(name = "aegis_refresh", required = false) String token, @CookieValue(name = "aegis_csrf", required = false) String cookie, @RequestHeader(name = "X-CSRF-Token", required = false) String header) {
        sameSite(cookie, header);
        if (token != null) service.logout(token);
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, cookie("aegis_refresh", "", true, "/api/v1/auth", Duration.ZERO).toString()).header(HttpHeaders.SET_COOKIE, cookie("aegis_csrf", "", false, "/", Duration.ZERO).toString()).build();
    }

    @PostMapping("/auth/forgot-password")
    @ResponseStatus(HttpStatus.ACCEPTED)
    void forgot(@Valid @RequestBody Address b, HttpServletRequest r) { service.forgot(clean(b.email()), r.getRemoteAddr()); }

    @PostMapping("/auth/reset-password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void reset(@Valid @RequestBody Reset b) { service.reset(b.token(), b.password()); }

    @PostMapping("/auth/switch-organization")
    ResponseEntity<Object> change(@Valid @RequestBody Switch b, HttpServletRequest r) { return signedIn(service.switchTo(b.organizationId(), r.getRemoteAddr(), r.getHeader("User-Agent"))); }

    @PostMapping("/auth/invitations/accept")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void accept(@Valid @RequestBody Join b, HttpServletRequest r) { service.acceptInvitation(b.token(), b.fullName(), b.password(), r.getRemoteAddr()); }

    @GetMapping("/me")
    Object me() { return service.me(); }

    @PostMapping("/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void password(@Valid @RequestBody NewPassword b) { service.changePassword(b.currentPassword(), b.newPassword()); }

    @PostMapping("/me/mfa/setup")
    Object setup(@Valid @RequestBody Password b) { return service.setupMfa(b.currentPassword()); }

    @PostMapping("/me/mfa/enable")
    Object enable(@Valid @RequestBody Code b) { return service.enableMfa(b.code().strip()); }

    @PostMapping("/me/mfa/disable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void disable(@Valid @RequestBody PasswordAndCode b) { service.disableMfa(b.currentPassword(), b.code().strip()); }

    @GetMapping("/me/sessions")
    Object devices() { return service.devices(); }

    @DeleteMapping("/me/sessions/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void end(@PathVariable UUID id) { service.endDevice(id); }
}
