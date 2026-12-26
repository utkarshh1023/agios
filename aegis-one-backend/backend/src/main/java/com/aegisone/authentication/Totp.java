package com.aegisone.authentication;

import com.aegisone.platform.Crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;

/** Six-digit codes from an authenticator app (RFC 6238). */
final class Totp {
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private Totp() {}

    static String secret() {
        var out = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte b : Crypto.bytes(20)) {
            buffer = buffer << 8 | b & 0xff;
            for (bits += 8; bits >= 5; bits -= 5) out.append(ALPHABET.charAt(buffer >> bits - 5 & 31));
        }
        return out.toString();
    }

    static String code(String secret, long step) {
        var key = new byte[secret.length() * 5 / 8];
        int buffer = 0, bits = 0, n = 0;
        for (char c : secret.toCharArray()) {
            buffer = buffer << 5 | ALPHABET.indexOf(c);
            if ((bits += 5) >= 8) key[n++] = (byte) (buffer >> (bits -= 8));
        }
        try {
            var mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            var h = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int o = h[19] & 15;
            return "%06d".formatted((ByteBuffer.wrap(h, o, 4).getInt() & 0x7fffffff) % 1_000_000);
        } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }

    static long now() { return System.currentTimeMillis() / 30_000; }

    /** The time step the code belongs to, or null. A step is accepted once, so a code seen by someone else is useless. */
    static Long match(String secret, String code, Long lastStep) {
        long now = now();
        for (long step : new long[]{now, now - 1, now + 1}) if ((lastStep == null || step > lastStep) && Crypto.same(code(secret, step), code)) return step;
        return null;
    }
}
