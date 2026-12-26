package com.aegisone.platform;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/** Everything needs a token unless it is listed here, so a new endpoint is closed until someone opens it. */
@Configuration
@EnableMethodSecurity
class SecurityConfig {
    static final String[] OPEN = {"/api/v1/auth/register", "/api/v1/auth/verify-email", "/api/v1/auth/login", "/api/v1/auth/mfa/verify", "/api/v1/auth/refresh", "/api/v1/auth/logout",
        "/api/v1/auth/forgot-password", "/api/v1/auth/reset-password", "/api/v1/auth/invitations/accept", "/api/v1/ingest/*", "/api/v1/live", "/api/v1/health/*", "/internal/metrics"};

    @Bean PasswordEncoder passwords() { return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); }

    @Bean UserDetailsService noBuiltInUsers() { return name -> { throw new UsernameNotFoundException(name); }; }

    @Bean
    SecurityFilterChain chain(HttpSecurity http, Tokens tokens, Callers callers, Redis redis, Settings settings, Db db) throws Exception {
        return http
            // No cookie opens the API: calls need a bearer header, which another site cannot send. The two
            // cookie-based calls (refresh and logout) check their own CSRF token.
            .csrf(c -> c.disable()).formLogin(f -> f.disable()).httpBasic(b -> b.disable()).logout(l -> l.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .headers(h -> h.contentSecurityPolicy(p -> p.policyDirectives("default-src 'none'; frame-ancestors 'none'")).referrerPolicy(r -> r.policy(ReferrerPolicy.NO_REFERRER)).cacheControl(c -> {}))
            .authorizeHttpRequests(a -> a.requestMatchers(OPEN).permitAll().anyRequest().authenticated())
            .exceptionHandling(e -> e.authenticationEntryPoint((request, response, error) -> write(db, response, 401, "unauthorized", "Sign in to continue."))
                .accessDeniedHandler((request, response, error) -> write(db, response, 403, "forbidden", "Your role does not allow this.")))
            .addFilterBefore(new BearerFilter(tokens, callers, redis, settings, db), UsernamePasswordAuthenticationFilter.class).build();
    }

    static void write(Db db, HttpServletResponse response, int status, String code, String detail) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.getWriter().write(db.json(Problems.answer(status, code, detail, java.util.List.of()).getBody()));
    }

    /** Reads the token, loads the caller and binds the request to the caller's organization. */
    static class BearerFilter extends OncePerRequestFilter {
        private final Tokens tokens;
        private final Callers callers;
        private final Redis redis;
        private final Settings settings;
        private final Db db;

        BearerFilter(Tokens tokens, Callers callers, Redis redis, Settings settings, Db db) { this.tokens = tokens; this.callers = callers; this.redis = redis; this.settings = settings; this.db = db; }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
            var header = request.getHeader("Authorization");
            var claims = header != null && header.startsWith("Bearer ") ? tokens.read(header.substring(7), "access") : null;
            if (claims == null) {
                chain.doFilter(request, response);
                return;
            }
            var user = UUID.fromString(claims.getSubject());
            var organization = claims.get("org") == null ? null : UUID.fromString((String) claims.get("org"));
            var caller = Tenant.as(organization, user, () -> callers.load(user, organization, UUID.fromString((String) claims.get("sid")), request.getRemoteAddr()));
            if (caller == null) { // signed out, removed or suspended since the token was made
                chain.doFilter(request, response);
                return;
            }
            if (!redis.within("api:" + user, settings.apiLimit())) {
                write(db, response, 429, "too_many_requests", "Too many requests. Wait a minute.");
                return;
            }
            SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(caller, null, AuthorityUtils.createAuthorityList(caller.permissions())));
            try {
                Tenant.as(organization, user, () -> {
                    try { chain.doFilter(request, response); } catch (IOException | ServletException e) { throw new Wrapped(e); }
                    return null;
                });
            } catch (Wrapped e) {
                if (e.getCause() instanceof IOException io) throw io;
                throw (ServletException) e.getCause();
            } finally {
                SecurityContextHolder.clearContext();
            }
        }
    }

    private static class Wrapped extends RuntimeException { Wrapped(Exception cause) { super(cause); } }
}
