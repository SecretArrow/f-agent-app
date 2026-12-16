package network.flop.agent.crypto;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

/**
 * BIP39 (English) mnemonic — substrate's 12-word seed source. The mini secret
 * seed = first 32 bytes of PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+pass, 2048).
 */
public final class Mnemonic {
    private static final SecureRandom RNG = new SecureRandom();
    private static String[] WORDS;
    private static final int[] WITH_BITS = {0, 128, 176, 208, 224, 240}; // checksum bits by word count

    private Mnemonic() {}

    public static synchronized String[] wordlist() {
        if (WORDS == null) throw new IllegalStateException("wordlist not loaded");
        return WORDS;
    }

    /** Call once from Application.onCreate with the bundled asset. */
    public static synchronized void load(InputStreamReader reader) throws IOException {
        List<String> words = new ArrayList<>(2048);
        try (BufferedReader br = new BufferedReader(reader)) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) words.add(line);
            }
        }
        if (words.size() != 2048) throw new IOException("expected 2048 words, got " + words.size());
        WORDS = words.toArray(new String[0]);
    }

    /** Generate a fresh 12-word mnemonic. */
    public static String generate() {
        byte[] entropy = new byte[16];
        RNG.nextBytes(entropy);
        return toMnemonic(entropy);
    }

    public static String toMnemonic(byte[] entropy) {
        int total = entropy.length * 8 + entropy.length / 4;
        BitSet bits = new BitSet(total);
        for (int i = 0; i < entropy.length * 8; i++) if ((entropy[i / 8] & (0x80 >>> (i % 8))) != 0) bits.set(i);
        byte[] hash = Hashing.sha256(entropy);
        int csBits = entropy.length / 4;
        for (int i = 0; i < csBits; i++) if ((hash[0] & (0x80 >>> i)) != 0) bits.set(entropy.length * 8 + i);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < total / 11; i++) {
            int idx = 0;
            for (int b = 0; b < 11; b++) if (bits.get(i * 11 + b)) idx |= 1 << (10 - b);
            if (sb.length() > 0) sb.append(' ');
            sb.append(wordlist()[idx]);
        }
        return sb.toString();
    }

    /** Validate the checksum of a mnemonic. */
    public static boolean isValid(String mnemonic) {
        try {
            byte[] entropyWithCs = entropyBits(mnemonic);
            return entropyWithCs != null;
        } catch (Exception e) {
            return false;
        }
    }

    /** Mini secret seed (32 bytes): PBKDF2-HMAC-SHA512(entropy, "mnemonic"+pass, 2048)[0..32]. */
    public static byte[] toSeed(String mnemonic, String passphrase) {
        String salt = "mnemonic" + (passphrase == null ? "" : passphrase);
        byte[] entropy = entropyBits(mnemonic);
        if (entropy == null) throw new IllegalArgumentException("invalid mnemonic");
        try {
            return pbkdf2HmacSha512(entropy, salt.getBytes(java.nio.charset.StandardCharsets.UTF_8), 2048, 32);
        } catch (Exception e) {
            throw new IllegalStateException("mnemonic seed derivation failed", e);
        }
    }

    /** PBKDF2-HMAC-SHA512 (single block, dkLen ≤ 64) over raw byte inputs. */
    private static byte[] pbkdf2HmacSha512(byte[] password, byte[] salt, int iterations, int dkLen) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA512");
        mac.init(new javax.crypto.spec.SecretKeySpec(password, "HmacSHA512"));
        byte[] saltI = new byte[salt.length + 4];
        System.arraycopy(salt, 0, saltI, 0, salt.length);
        saltI[salt.length + 3] = 1; // INT(1) big endian block counter
        byte[] u = mac.doFinal(saltI); // U1 = HMAC(P, S || INT(1))
        byte[] t = u.clone();
        for (int i = 1; i < iterations; i++) {
            u = mac.doFinal(u);
            for (int j = 0; j < 64; j++) t[j] ^= u[j];
        }
        byte[] out = new byte[dkLen];
        System.arraycopy(t, 0, out, 0, dkLen);
        return out;
    }

    private static byte[] entropyBits(String mnemonic) {
        String[] ws = mnemonic.trim().toLowerCase().split("\\s+");
        int wc = ws.length;
        if (wc < 12 || wc > 24 || wc % 3 != 0 || WORDS == null) return null;
        List<String> wl = new ArrayList<>(2048);
        for (String w : WORDS) wl.add(w);
        int total = wc * 11;
        BitSet bits = new BitSet(total);
        for (int i = 0; i < wc; i++) {
            int idx = wl.indexOf(ws[i]);
            if (idx < 0) return null;
            for (int b = 0; b < 11; b++) if ((idx & (1 << (10 - b))) != 0) bits.set(i * 11 + b);
        }
        int entBits = total - total / 33;
        int csBits = total / 33;
        byte[] entropy = new byte[entBits / 8];
        for (int i = 0; i < entBits; i++) if (bits.get(i)) entropy[i / 8] |= (byte) (0x80 >>> (i % 8));
        byte[] hash = Hashing.sha256(entropy);
        for (int i = 0; i < csBits; i++)
            if (bits.get(entBits + i) != ((hash[0] & (0x80 >>> i)) != 0)) return null;
        return entropy;
    }

    private static byte[] pbkdf2Sha512(char[] password, char[] salt, int iterations, int dkLen64, int outLen32) {
        javax.crypto.SecretKeyFactory f;
        try {
            f = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        try {
            javax.crypto.spec.PBEKeySpec spec = new javax.crypto.spec.PBEKeySpec(password, new String(salt).getBytes(java.nio.charset.StandardCharsets.UTF_8), iterations, 512);
            byte[] full = f.generateSecret(spec).getEncoded();
            byte[] out = new byte[outLen32];
            System.arraycopy(full, 0, out, 0, outLen32);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("pbkdf2 failed", e);
        }
    }
}
