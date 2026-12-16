package network.flop.agent.chain;

/** Minimal pure-Java XXHash64 (needed for substrate twox64/twox128 storage keys). */
public final class XxHash64 {
    private static final long P1 = 0x9E3779B185EBCA87L;
    private static final long P2 = 0xC2B2AE3D27D4EB4FL;
    private static final long P3 = 0x165667B19E3779F9L;
    private static final long P4 = 0x85EBCA77C2B2AE63L;
    private static final long P5 = 0x27D4EB2F165667C5L;

    private XxHash64() {}

    public static long hash(byte[] input, long seed) {
        int len = input.length;
        int i = 0;
        long h;
        if (len >= 32) {
            long v1 = seed + P1 + P2, v2 = seed + P2, v3 = seed, v4 = seed - P1;
            do {
                v1 += le(input, i) * P2; v1 = rotl(v1, 31); v1 *= P1; i += 8;
                v2 += le(input, i) * P2; v2 = rotl(v2, 31); v2 *= P1; i += 8;
                v3 += le(input, i) * P2; v3 = rotl(v3, 31); v3 *= P1; i += 8;
                v4 += le(input, i) * P2; v4 = rotl(v4, 31); v4 *= P1; i += 8;
            } while (i + 32 <= len);
            h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18);
            h = mergeRound(h, v1, 1); h = mergeRound(h, v2, 7); h = mergeRound(h, v3, 12); h = mergeRound(h, v4, 18);
        } else {
            h = seed + P5;
        }
        h += len;
        while (i + 8 <= len) {
            long k = le(input, i) * P2;
            k = rotl(k, 31) * P1;
            h ^= k;
            h = rotl(h, 27) * P1 + P4;
            i += 8;
        }
        if (i + 4 <= len) {
            h ^= (le32(input, i) & 0xFFFFFFFFL) * P1;
            h = rotl(h, 23) * P2 + P3;
            i += 4;
        }
        while (i < len) {
            h ^= (input[i] & 0xFFL) * P5;
            h = rotl(h, 11) * P1;
            i++;
        }
        h ^= h >>> 33;
        h *= P2;
        h ^= h >>> 29;
        h *= P3;
        h ^= h >>> 32;
        return h;
    }

    public static byte[] hash64(byte[] input, long seed) {
        long h = hash(input, seed);
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) out[i] = (byte) (h >>> (8 * i));
        return out;
    }

    /** twox128 = xxh64(seed 0) ‖ xxh64(seed 1). */
    public static byte[] twox128(byte[] input) {
        byte[] a = hash64(input, 0), b = hash64(input, 1);
        byte[] out = new byte[16];
        System.arraycopy(a, 0, out, 0, 8);
        System.arraycopy(b, 0, out, 8, 8);
        return out;
    }

    private static long mergeRound(long acc, long val, int rot) {
        long v = val;
        v ^= v >>> 33; v *= P2; v ^= v >>> 29; v *= P3; v ^= v >>> 32;
        return (acc ^ v) * P1 + P4;
    }

    private static long rotl(long x, int r) { return (x << r) | (x >>> (64 - r)); }

    private static long le(byte[] b, int off) {
        long v = 0;
        for (int i = 7; i >= 0; i--) v = (v << 8) | (b[off + i] & 0xFFL);
        return v;
    }

    private static int le32(byte[] b, int off) {
        return (b[off] & 0xFF) | (b[off + 1] & 0xFF) << 8 | (b[off + 2] & 0xFF) << 16 | (b[off + 3] & 0xFF) << 24;
    }
}
