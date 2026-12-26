package com.aegisone.platform;

/** A refusal the caller may read. Anything else that goes wrong is answered with a neutral message. */
public class ApiException extends RuntimeException {
    public final int status;
    public final String code;

    public ApiException(int status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public static ApiException invalid(String message) { return new ApiException(400, "invalid", message); }
    public static ApiException unauthorized(String message) { return new ApiException(401, "unauthorized", message); }
    public static ApiException forbidden(String message) { return new ApiException(403, "forbidden", message); }
    /** Also for records of another organization, so nobody learns that they exist. */
    public static ApiException missing(String what) { return new ApiException(404, "not_found", what + " not found."); }
    public static ApiException conflict(String message) { return new ApiException(409, "conflict", message); }
    public static ApiException busy(String message) { return new ApiException(429, "too_many_requests", message); }
}
