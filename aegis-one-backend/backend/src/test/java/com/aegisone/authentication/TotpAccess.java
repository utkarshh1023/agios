package com.aegisone.authentication;

/** Lets tests act as an authenticator app. */
public final class TotpAccess {
    private TotpAccess() {}
    public static String code(String secret) { return Totp.code(secret, Totp.now()); }
    public static String code(String secret, long step) { return Totp.code(secret, step); }
}
