package network.flop.agent.scale;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;

/** SCALE encoder primitives (little endian, compact integers). */
public final class ScaleWriter {
    private final ByteArrayOutputStream buf = new ByteArrayOutputStream();

    public byte[] toBytes() { return buf.toByteArray(); }
    public int size() { return buf.size(); }

    public ScaleWriter u8(int v) { buf.write(v & 0xFF); return this; }
    public ScaleWriter u16(int v) { buf.write(v & 0xFF); buf.write((v >>> 8) & 0xFF); return this; }
    public ScaleWriter u32(long v) {
        buf.write((int) (v & 0xFF)); buf.write((int) ((v >>> 8) & 0xFF));
        buf.write((int) ((v >>> 16) & 0xFF)); buf.write((int) ((v >>> 24) & 0xFF));
        return this;
    }
    public ScaleWriter u64(BigInteger v) {
        for (int i = 0; i < 8; i++) buf.write(v.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).intValue());
        return this;
    }
    public ScaleWriter u64(long v) { return u64(BigInteger.valueOf(v)); }
    public ScaleWriter u128(BigInteger v) {
        for (int i = 0; i < 16; i++) buf.write(v.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).intValue());
        return this;
    }
    public ScaleWriter bool(boolean b) { buf.write(b ? 1 : 0); return this; }
    public ScaleWriter bytes(byte[] b) { buf.write(b, 0, b.length); return this; }

    /** fixed 32-byte hash (model_hash, channel id, …). */
    public ScaleWriter hash256(byte[] b32) {
        if (b32.length != 32) throw new IllegalArgumentException("expected 32 bytes, got " + b32.length);
        return bytes(b32);
    }
    public ScaleWriter accountId32(byte[] pub32) { return hash256(pub32); }

    public ScaleWriter compactLong(long v) { return compact(BigInteger.valueOf(v)); }

    public ScaleWriter compact(BigInteger v) {
        if (v.signum() < 0) throw new IllegalArgumentException("compact of negative " + v);
        if (v.compareTo(BigInteger.valueOf(63)) <= 0) {
            buf.write(v.shiftLeft(2).intValue());
        } else if (v.compareTo(BigInteger.valueOf(0x3FFF)) <= 0) {
            long x = v.shiftLeft(2).longValue() | 0x01;
            buf.write((int) (x & 0xFF)); buf.write((int) ((x >>> 8) & 0xFF));
        } else if (v.compareTo(BigInteger.valueOf(0x3FFFFFFF)) <= 0) {
            long x = v.shiftLeft(2).longValue() | 0x02;
            buf.write((int) (x & 0xFF)); buf.write((int) ((x >>> 8) & 0xFF));
            buf.write((int) ((x >>> 16) & 0xFF)); buf.write((int) ((x >>> 24) & 0xFF));
        } else {
            int byteLen = (v.bitLength() + 7) / 8;
            if (byteLen > 67) throw new IllegalArgumentException("compact too large");
            buf.write(((byteLen - 4) << 2) | 0x03);
            byte[] le = new byte[byteLen];
            for (int i = 0; i < byteLen; i++) le[i] = v.shiftRight(i * 8).and(BigInteger.valueOf(0xFF)).byteValue();
            buf.write(le, 0, byteLen);
        }
        return this;
    }

    /** Option<T> */
    public ScaleWriter optionNone() { buf.write(0); return this; }
    public ScaleWriter optionSome() { buf.write(1); return this; }

    /** Vec<T> length prefix. */
    public ScaleWriter vecLen(int len) { return compact(BigInteger.valueOf(len)); }

    /** SCALE Bytes with compact length prefix. */
    public ScaleWriter lenPrefixed(byte[] b) {
        compact(BigInteger.valueOf(b.length));
        buf.write(b, 0, b.length);
        return this;
    }
}
