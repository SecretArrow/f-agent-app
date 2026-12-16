package network.flop.agent.wallet;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * wallets.json field encryption — the flop-testnet scheme (main.js):
 * secrets ("mnemonic", "didPrivateKey") are stored as
 *   enc:v2:<iv_b64>.<authTag_b64>.<ciphertext_b64>
 * AES-256-GCM, key = SHA-256(keystorePasswordBytes || "flop-wallet-fields:v2").
 * Legacy enc:v1 uses the same wire format but a master key (FLOP_SECRETS_KEY)
 * instead of the per-wallet keystorePassword.
 */
public final class WalletsCrypto {
    public static final String V2_PREFIX = "enc:v2:";
    public static final String V1_PREFIX = "enc:v1:";
    private static final byte[] FIELD_DOMAIN = "flop-wallet-fields:v2".getBytes(StandardCharsets.UTF_8);
    private static final int IV_LEN = 12, TAG_BITS = 128;
    private static final SecureRandom RNG = new SecureRandom();

    private WalletsCrypto() {}

    /** Random per-wallet keystorePassword: 64 hex chars = 32 random bytes (main.js randomWalletPassword). */
    public static String randomKeystorePassword() {
        byte[] b = new byte[32];
        RNG.nextBytes(b);
        return toHex(b);
    }

    /** walletFieldKeyFromPassword: hex-64 passwords decode to raw bytes, others use UTF-8. */
    public static byte[] fieldKey(String keystorePassword) {
        byte[] pw = isHex64(keystorePassword)
                ? fromHex(keystorePassword)
                : String.valueOf(keystorePassword == null ? "" : keystorePassword).getBytes(StandardCharsets.UTF_8);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(pw);
            md.update(FIELD_DOMAIN);
            return md.digest();
        } catch (Exception e) {
            throw new IllegalStateException("sha-256 unavailable", e);
        }
    }

    /** FLOP_SECRETS_KEY: 64 hex chars or base64 of 32 bytes. */
    public static byte[] v1MasterKey(String spec) {
        if (spec == null) return null;
        String s = spec.trim();
        if (isHex64(s)) return fromHex(s);
        try {
            byte[] b = Base64.getDecoder().decode(s);
            if (b.length == 32) return b;
        } catch (IllegalArgumentException ignore) {
        }
        throw new IllegalArgumentException("FLOP_SECRETS_KEY must be 64 hex chars or base64 of 32 bytes");
    }

    public static String encryptV2(String plaintext, String keystorePassword) {
        return aesGcmEncrypt(plaintext, fieldKey(keystorePassword), V2_PREFIX);
    }

    /** Decrypt a stored secret: enc:v2 with the wallet's keystorePassword, enc:v1 with the master key, plaintext as-is. */
    public static String decrypt(String stored, String keystorePassword, byte[] v1MasterKey) {
        if (stored == null) return null;
        if (stored.startsWith(V2_PREFIX)) {
            if (keystorePassword == null)
                throw new IllegalStateException("enc:v2 secret needs the wallet keystorePassword");
            return aesGcmDecrypt(stored, fieldKey(keystorePassword), V2_PREFIX);
        }
        if (stored.startsWith(V1_PREFIX)) {
            if (v1MasterKey == null)
                throw new IllegalStateException("enc:v1 secret needs FLOP_SECRETS_KEY (legacy master key)");
            return aesGcmDecrypt(stored, v1MasterKey, V1_PREFIX);
        }
        return stored; // legacy plaintext
    }

    static String aesGcmEncrypt(String plaintext, byte[] key, String prefix) {
        try {
            byte[] iv = new byte[IV_LEN];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            byte[] out = c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8)); // ciphertext ‖ tag
            byte[] tag = Arrays.copyOfRange(out, out.length - 16, out.length);
            byte[] ct = Arrays.copyOfRange(out, 0, out.length - 16);
            return prefix
                    + Base64.getEncoder().encodeToString(iv) + "."
                    + Base64.getEncoder().encodeToString(tag) + "."
                    + Base64.getEncoder().encodeToString(ct);
        } catch (Exception e) {
            throw new IllegalStateException("AES-256-GCM encrypt failed", e);
        }
    }

    static String aesGcmDecrypt(String stored, byte[] key, String prefix) {
        try {
            String[] parts = stored.substring(prefix.length()).split("\\.");
            if (parts.length != 3) throw new IllegalArgumentException("format ciphertext tidak valid");
            byte[] iv = Base64.getDecoder().decode(parts[0]);
            byte[] tag = Base64.getDecoder().decode(parts[1]);
            byte[] ct = Base64.getDecoder().decode(parts[2]);
            byte[] in = new byte[ct.length + tag.length];
            System.arraycopy(ct, 0, in, 0, ct.length);
            System.arraycopy(tag, 0, in, ct.length, tag.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            return new String(c.doFinal(in), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("AES-256-GCM decrypt failed (wrong key or corrupted data)", e);
        }
    }

    public static boolean isEncrypted(String value) {
        return value != null && (value.startsWith(V2_PREFIX) || value.startsWith(V1_PREFIX));
    }

    static boolean isHex64(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    static byte[] fromHex(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        return out;
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
