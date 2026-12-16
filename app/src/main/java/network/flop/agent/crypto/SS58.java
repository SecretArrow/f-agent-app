package network.flop.agent.crypto;

import java.util.Arrays;

/**
 * SS58 (Substrate address) codec — default format 42 used by FLOP Testnet.
 * body = [version u8] ++ payload; checksum = blake2b512("SS58PRE" ++ body) prefix bytes.
 */
public final class SS58 {
    public static final int FLOP_FORMAT = 42;
    private static final String ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private SS58() {}

    public static String encode(byte[] pubKey32, int format) {
        byte[] body = new byte[1 + pubKey32.length];
        body[0] = (byte) format;
        System.arraycopy(pubKey32, 0, body, 1, pubKey32.length);
        byte[] prefix = Hashing.utf8("SS58PRE");
        byte[] pre = new byte[prefix.length + body.length];
        System.arraycopy(prefix, 0, pre, 0, prefix.length);
        System.arraycopy(body, 0, pre, prefix.length, body.length);
        byte[] hash = Hashing.blake2b512(pre);
        byte[] checksum = Arrays.copyOf(hash, body.length > 32 ? 2 : 2);
        byte[] data = new byte[body.length + 2];
        System.arraycopy(body, 0, data, 0, body.length);
        System.arraycopy(checksum, 0, data, body.length, 2);
        return base58Encode(data);
    }

    public static String encode(byte[] pubKey32) { return encode(pubKey32, FLOP_FORMAT); }

    /** Decode an ss58 address into its 32-byte public key; verifies the checksum. */
    public static byte[] decode(String address) {
        byte[] data = base58Decode(address);
        if (data.length < 6) throw new IllegalArgumentException("ss58 address too short");
        byte[] body = Arrays.copyOf(data, data.length - 2);
        byte[] checksum = Arrays.copyOfRange(data, data.length - 2, data.length);
        byte[] prefix = Hashing.utf8("SS58PRE");
        byte[] pre = new byte[prefix.length + body.length];
        System.arraycopy(prefix, 0, pre, 0, prefix.length);
        System.arraycopy(body, 0, pre, prefix.length, body.length);
        byte[] hash = Hashing.blake2b512(pre);
        if (checksum[0] != hash[0] || checksum[1] != hash[1])
            throw new IllegalArgumentException("invalid ss58 checksum in " + mask(address));
        if (body.length == 33) return Arrays.copyOfRange(body, 1, 33);
        if (body.length == 32) return body; // raw
        throw new IllegalArgumentException("unsupported ss58 body length " + body.length);
    }

    private static String mask(String s) { return s.length() <= 12 ? s : s.substring(0, 8) + "…" + s.substring(s.length() - 4); }

    public static String base58Encode(byte[] input) {
        if (input.length == 0) return "";
        int zeros = 0;
        while (zeros < input.length && input[zeros] == 0) zeros++;
        byte[] b = copyOfRange(input, zeros, input.length);
        char[] out = new char[(b.length + 4) / 5 * 8 + 1]; // upper bound
        int outLen = 0;
        java.math.BigInteger n = new java.math.BigInteger(1, b);
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        while (n.signum() > 0) {
            java.math.BigInteger[] qr = n.divideAndRemainder(base);
            out[outLen++] = ALPHABET.charAt(qr[1].intValue());
            n = qr[0];
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < zeros; i++) sb.append('1');
        for (int i = outLen - 1; i >= 0; i--) sb.append(out[i]);
        return sb.toString();
    }

    public static byte[] base58Decode(String s) {
        java.math.BigInteger n = java.math.BigInteger.ZERO;
        java.math.BigInteger base = java.math.BigInteger.valueOf(58);
        int zeros = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            int idx = -1;
            for (int j = 0; j < ALPHABET.length(); j++) if (ALPHABET.charAt(j) == c) { idx = j; break; }
            if (idx < 0) throw new IllegalArgumentException("invalid base58 char");
            if (i == zeros && idx == 0) zeros++;
            n = n.multiply(base).add(java.math.BigInteger.valueOf(idx));
        }
        byte[] mag = n.toByteArray();
        // strip sign byte if present
        byte[] mag2 = (mag.length > 1 && mag[0] == 0) ? Arrays.copyOfRange(mag, 1, mag.length) : mag;
        byte[] out = new byte[zeros + mag2.length];
        System.arraycopy(mag2, 0, out, zeros, mag2.length);
        return out;
    }

    private static byte[] copyOfRange(byte[] src, int from, int to) { return Arrays.copyOfRange(src, from, to); }
}
