package network.flop.agent.scale;

import java.math.BigInteger;

/** SCALE decoder primitives over a hex/byte buffer. */
public final class ScaleReader {
    private final byte[] data;
    private int pos;

    public ScaleReader(byte[] data) { this.data = data; this.pos = 0; }

    public int position() { return pos; }
    public int remaining() { return data.length - pos; }
    public void require(int n) {
        if (pos + n > data.length) throw new IllegalArgumentException(
                "scale underflow: need " + n + " bytes at offset " + pos + " of " + data.length);
    }

    public int u8() { require(1); return data[pos++] & 0xFF; }
    public int u16() { require(2); int v = (data[pos] & 0xFF) | (data[pos + 1] & 0xFF) << 8; pos += 2; return v; }
    public long u32() { require(4); long v = 0; for (int i = 0; i < 4; i++) v |= (long) (data[pos + i] & 0xFF) << (8 * i); pos += 4; return v; }
    public BigInteger u64() { return fixed(8); }
    public BigInteger u128() { return fixed(16); }

    public BigInteger fixed(int bytes) {
        require(bytes);
        BigInteger v = BigInteger.ZERO;
        for (int i = bytes - 1; i >= 0; i--) v = v.shiftLeft(8).or(BigInteger.valueOf(data[pos + i] & 0xFF));
        pos += bytes;
        return v;
    }

    public boolean bool() { return u8() == 1; }

    public byte[] bytes(int n) {
        require(n);
        byte[] out = new byte[n];
        System.arraycopy(data, pos, out, 0, n);
        pos += n;
        return out;
    }

    public byte[] hash256() { return bytes(32); }

    public BigInteger compact() {
        int first = u8();
        int mode = first & 0x03;
        if (mode == 0) return BigInteger.valueOf(first >>> 2);
        if (mode == 1) {
            int second = u8();
            return BigInteger.valueOf(((first >>> 2) | (second << 6)) & 0xFFFF);
        }
        if (mode == 2) {
            long v = 0;
            for (int i = 0; i < 3; i++) v |= (long) (data[pos + i] & 0xFF) << (8 * i + 6);
            v |= (long) (first >>> 2) & 0x3F;
            pos += 3;
            return BigInteger.valueOf(v);
        }
        int byteLen = (first >>> 2) + 4;
        require(byteLen);
        BigInteger v = BigInteger.ZERO;
        for (int i = byteLen - 1; i >= 0; i--) v = v.shiftLeft(8).or(BigInteger.valueOf(data[pos + i] & 0xFF));
        pos += byteLen;
        return v;
    }

    /** Option: 0=None, 1=Some */
    public boolean optionSome() {
        int b = u8();
        if (b == 0) return false;
        if (b == 1) return true;
        throw new IllegalArgumentException("bad option discriminant " + b);
    }

    public int vecLen() { return compact().intValueExact(); }

    /** Decode a `Vec<T>` header and return the count (caller iterates `count` items). */
    public int vecHeader() { return vecLen(); }
}
