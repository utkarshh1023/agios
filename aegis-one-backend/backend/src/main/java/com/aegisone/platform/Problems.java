package com.aegisone.platform;

import com.aegisone.audit.Audit;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/** One error shape for the whole API (RFC 9457). Internal details go to the log, never to the caller. */
@RestControllerAdvice
class Problems {
    private static final Logger log = LoggerFactory.getLogger(Problems.class);
    private final Audit audit;

    Problems(Audit audit) { this.audit = audit; }

    static ResponseEntity<Map<String, Object>> answer(int status, String code, String detail, List<Map<String, String>> errors) {
        var body = new java.util.LinkedHashMap<String, Object>();
        body.put("type", "about:blank");
        body.put("title", HttpStatus.valueOf(status).getReasonPhrase());
        body.put("status", status);
        body.put("detail", detail);
        body.put("code", code);
        body.put("request_id", UUID.randomUUID().toString());
        if (!errors.isEmpty()) body.put("errors", errors);
        var response = ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON);
        if (status == 429) response.header("Retry-After", "60");
        return response.body(body);
    }

    @ExceptionHandler
    ResponseEntity<Map<String, Object>> known(ApiException e) { return answer(e.status, e.code, e.getMessage(), List.of()); }

    @ExceptionHandler
    ResponseEntity<Map<String, Object>> denied(AccessDeniedException e, HttpServletRequest request) {
        var caller = Caller.currentOrNull();
        if (caller == null) return answer(401, "unauthorized", "Sign in to continue.", List.of());
        if (caller.mfaMissing()) return answer(403, "mfa_setup_required", "Turn on two-step sign-in first. Your role requires it.", List.of());
        if (caller.organizationId() != null) audit.denied(request.getMethod().toLowerCase() + "." + request.getRequestURI().replaceFirst("^/api/v1/", "").replaceAll("[0-9a-f-]{36}", "*"));
        return answer(403, "forbidden", "Your role does not allow this.", List.of());
    }

    @ExceptionHandler
    ResponseEntity<Map<String, Object>> invalid(MethodArgumentNotValidException e) {
        var errors = e.getBindingResult().getFieldErrors().stream().map(f -> Map.of("field", snake(f.getField()), "message", String.valueOf(f.getDefaultMessage()))).toList();
        var first = errors.isEmpty() ? "The request is not valid." : words(errors.getFirst().get("field")) + " " + errors.getFirst().get("message") + ".";
        return answer(400, "invalid", first, errors);
    }

    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    ResponseEntity<Map<String, Object>> unreadable(Exception e, HttpServletRequest request) {
        // An id that is not an id cannot belong to anything.
        return e instanceof MethodArgumentTypeMismatchException m && m.getRequiredType() == UUID.class ? answer(404, "not_found", "Not found.", List.of())
            : answer(400, "invalid", "The request could not be read. Check the field names and values.", List.of());
    }

    @ExceptionHandler
    ResponseEntity<Map<String, Object>> clash(DataIntegrityViolationException e) {
        log.warn("refused by the database: {}", e.getMostSpecificCause().getMessage());
        return answer(409, "conflict", "This conflicts with what is already stored.", List.of());
    }

    @ExceptionHandler
    ResponseEntity<Map<String, Object>> other(Exception e) {
        if (e instanceof ErrorResponse r) return answer(r.getStatusCode().value(), "invalid", r.getStatusCode().value() == 404 ? "Not found." : "The request is not valid.", List.of());
        var answer = answer(500, "internal", "Something went wrong on our side. Try again in a moment.", List.of());
        log.error("request {} failed", answer.getBody().get("request_id"), e);
        return answer;
    }

    private static String snake(String s) { return s.replaceAll("([A-Z])", "_$1").toLowerCase(); }
    private static String words(String s) { var t = s.replace('_', ' '); return Character.toUpperCase(t.charAt(0)) + t.substring(1); }
}
