package network.flop.agent.crypto;

import org.bouncycastle.crypto.digests.Blake2bDigest;

import java.nio.charset.StandardCharsets;

/** Blake2b-256 / 512 — identical to substrate's blake2_256 / blake2_512. */
public final class Hashing {
    private Hashing() {}

    public static byte[] blake2b256(byte[]... parts) {
        Blake2bDigest d = new Blake2bDigest(256);
        for (byte[] p : parts) if (p != null) d.update(p, 0, p.length);
        byte[] out = new byte[32];
        d.doFinal(out, 0);
        return out;
    }

    /** blake2b with a 16-byte digest — substrate's blake2_128 (Blake2_128Concat hasher). */
    public static byte[] blake2b128(byte[]... parts) {
        Blake2bDigest d = new Blake2bDigest(128);
        for (byte[] p : parts) if (p != null) d.update(p, 0, p.length);
        byte[] out = new byte[16];
        d.doFinal(out, 0);
        return out;
    }

    public static byte[] blake2b512(byte[]... parts) {
        Blake2bDigest d = new Blake2bDigest(512);
        for (byte[] p : parts) if (p != null) d.update(p, 0, p.length);
        byte[] out = new byte[64];
        d.doFinal(out, 0);
        return out;
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) if (p != null) md.update(p);
            return md.digest();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
}
