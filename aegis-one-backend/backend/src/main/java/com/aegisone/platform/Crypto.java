package com.aegisone.platform;

import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/** Random tokens, fingerprints, signatures and encryption of the few secrets that must be readable again. */
@Component
public class Crypto {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final SecretKeySpec key;

    Crypto(Settings settings) { key = new SecretKeySpec(digest(settings.encryptionKey().getBytes(StandardCharsets.UTF_8)), "AES"); }

    public static byte[] bytes(int n) { var b = new byte[n]; RANDOM.nextBytes(b); return b; }
    public static String token() { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(32)); }
    private static byte[] digest(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    public static String sha256(byte[] data) { return HexFormat.of().formatHex(digest(data)); }
    public static String sha256(String text) { return sha256(text.getBytes(StandardCharsets.UTF_8)); }
    public static boolean same(String a, String b) { return a != null && b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8)); }

    static byte[] hmac(String algorithm, byte[] key, byte[] data) {
        try { var mac = Mac.getInstance(algorithm); mac.init(new SecretKeySpec(key, algorithm)); return mac.doFinal(data); } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    public static String sign(String text, String key) { return HexFormat.of().formatHex(hmac("HmacSHA256", key.getBytes(StandardCharsets.UTF_8), text.getBytes(StandardCharsets.UTF_8))); }

    public String encrypt(String text) {
        try {
            var iv = bytes(12);
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            var sealed = cipher.doFinal(text.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(ByteBuffer.allocate(12 + sealed.length).put(iv).put(sealed).array());
        } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }

    public String decrypt(String text) {
        try {
            var data = Base64.getDecoder().decode(text);
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, data, 0, 12));
            return new String(cipher.doFinal(data, 12, data.length - 12), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) { throw new IllegalStateException("a stored secret could not be read; was ENCRYPTION_KEY changed?", e); }
    }
}
