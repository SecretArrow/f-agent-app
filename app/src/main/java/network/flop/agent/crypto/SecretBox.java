package network.flop.agent.crypto;

import org.bouncycastle.crypto.engines.XSalsa20Engine;
import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

/**
 * NaCl crypto_secretbox (XSalsa20-Poly1305) — the cipher used inside the
 * polkadot keystore JSON ("xsalsa20-poly1305").
 *
 * The first 32 keystream bytes carry the one-time poly1305 key. Following
 * @polkadot/util-crypto's naclSecretbox, the stored box is the tweetnacl
 * output with its 16 zero header bytes stripped: [tag16 ‖ ciphertext].
 */
public final class SecretBox {
    private SecretBox() {}

    public static byte[] seal(byte[] plaintext, byte[] key32, byte[] nonce24) {
        XSalsa20Engine engine = new XSalsa20Engine();
        engine.init(true, new ParametersWithIV(new KeyParameter(key32), nonce24));
        byte[] block0 = new byte[32];
        engine.processBytes(block0, 0, 32, block0, 0);
        byte[] ct = new byte[plaintext.length];
        engine.processBytes(plaintext, 0, plaintext.length, ct, 0);
        byte[] tag = poly1305(ct, block0);
        byte[] box = new byte[16 + ct.length];
        System.arraycopy(tag, 0, box, 0, 16);
        System.arraycopy(ct, 0, box, 16, ct.length);
        return box;
    }

    /** Open a sealed box; returns null on tag mismatch (never throws on bad key). */
    public static byte[] open(byte[] box, byte[] key32, byte[] nonce24) {
        if (box.length < 16) return null;
        XSalsa20Engine engine = new XSalsa20Engine();
        engine.init(false, new ParametersWithIV(new KeyParameter(key32), nonce24));
        byte[] block0 = new byte[32];
        engine.processBytes(block0, 0, 32, block0, 0);
        byte[] ct = new byte[box.length - 16];
        System.arraycopy(box, 16, ct, 0, ct.length);
        byte[] tag = poly1305(ct, block0);
        for (int i = 0; i < 16; i++) if (tag[i] != box[i]) return null;
        byte[] m = new byte[ct.length];
        engine.processBytes(ct, 0, ct.length, m, 0);
        return m;
    }

    private static byte[] poly1305(byte[] msg, byte[] key32) {
        Poly1305 mac = new Poly1305();
        mac.init(new KeyParameter(key32));
        mac.update(msg, 0, msg.length);
        byte[] out = new byte[16];
        mac.doFinal(out, 0);
        return out;
    }
}
