package network.flop.agent.crypto;

import com.lambdaworks.crypto.SCrypt;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Polkadot.js keystore JSON (generation 3) codec — the wallet file format the
 * FLOP agent uses ("polkadotjs-export.json"): scrypt KDF + xsalsa20-poly1305
 * over a pkcs8 body of {header ‖ secret64 ‖ divider ‖ publicKey32}.
 */
public final class KeystoreCodec {
    private static final byte[] PAIR_HDR = Hex.decode("3053020101300506032b657004220420"); // pkcs8 "Substrate" wrapper
    private static final byte[] PAIR_DIV = Hex.decode("a123032100");
    private static final int SCRYPT_LEN = 44; // salt 32 ++ N,p,r LE u32 each
    private static final int NONCE_LEN = 24;
    private static final int SCRYPT_DEFAULT_N = 1 << 17, SCRYPT_DEFAULT_P = 1, SCRYPT_DEFAULT_R = 8;
    private static final SecureRandom RNG = new SecureRandom();

    private KeystoreCodec() {}

    public static class Pair {
        public final byte[] secret64;  // key ‖ nonce (sr25519 expanded secret)
        public final byte[] publicKey32;

        public Pair(byte[] secret64, byte[] publicKey32) {
            this.secret64 = secret64;
            this.publicKey32 = publicKey32;
        }
    }

    /** Encrypt a keypair into a polkadot keystore JSON object (scrypt + xsalsa20-poly1305). */
    public static JSONObject encode(String address, String cryptoType, byte[] secret64, byte[] publicKey32, String password) {
        byte[] body = new byte[PAIR_HDR.length + secret64.length + PAIR_DIV.length + publicKey32.length];
        int off = 0;
        System.arraycopy(PAIR_HDR, 0, body, off, PAIR_HDR.length); off += PAIR_HDR.length;
        System.arraycopy(secret64, 0, body, off, secret64.length); off += secret64.length;
        System.arraycopy(PAIR_DIV, 0, body, off, PAIR_DIV.length); off += PAIR_DIV.length;
        System.arraycopy(publicKey32, 0, body, off, publicKey32.length);

        byte[] salt = new byte[32];
        RNG.nextBytes(salt);
        byte[] key = scryptKey(password, salt, SCRYPT_DEFAULT_N, SCRYPT_DEFAULT_P, SCRYPT_DEFAULT_R);
        byte[] nonce = new byte[NONCE_LEN];
        RNG.nextBytes(nonce);
        byte[] box = SecretBox.seal(body, key, nonce);

        byte[] blob = new byte[SCRYPT_LEN + NONCE_LEN + box.length];
        System.arraycopy(salt, 0, blob, 0, 32);
        putU32LE(blob, 32, SCRYPT_DEFAULT_N);
        putU32LE(blob, 36, SCRYPT_DEFAULT_P);
        putU32LE(blob, 40, SCRYPT_DEFAULT_R);
        System.arraycopy(nonce, 0, blob, SCRYPT_LEN, NONCE_LEN);
        System.arraycopy(box, 0, blob, SCRYPT_LEN + NONCE_LEN, box.length);

        JSONObject json = new JSONObject();
        try {
            json.put("encoded", Base64.getEncoder().encodeToString(blob));
            json.put("address", address);
            json.put("cryptoType", cryptoType);
            JSONObject meta = new JSONObject();
            meta.put("name", "flop-app");
            meta.put("whenCreated", System.currentTimeMillis());
            json.put("meta", meta);
            JSONObject encoding = new JSONObject();
            encoding.put("content", new JSONArray("[\"pkcs8\",\"" + cryptoType + "\"]"));
            encoding.put("type", new JSONArray("[\"scrypt\",\"xsalsa20-poly1305\"]"));
            encoding.put("version", "3");
            json.put("encoding", encoding);
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
        return json;
    }

    /** Decrypt a polkadot keystore JSON into the raw pair. Throws on bad password/format. */
    public static Pair decode(JSONObject json, String password) throws Exception {
        JSONObject enc = json.getJSONObject("encoding");
        JSONArray types = enc.getJSONArray("type");
        boolean scrypt = false, salsa = false;
        for (int i = 0; i < types.length(); i++) {
            String t = types.getString(i);
            if ("scrypt".equals(t)) scrypt = true;
            if ("xsalsa20-poly1305".equals(t)) salsa = true;
        }
        if (!salsa) throw new IllegalArgumentException("unsupported keystore cipher: " + types);
        byte[] blob = Base64.getDecoder().decode(json.getString("encoded"));
        if (blob.length < SCRYPT_LEN + NONCE_LEN + 48) throw new IllegalArgumentException("keystore blob too short");

        byte[] key;
        int from;
        if (scrypt) {
            byte[] salt = Arrays.copyOfRange(blob, 0, 32);
            int n = readU32LE(blob, 32), p = readU32LE(blob, 36), r = readU32LE(blob, 40);
            key = scryptKey(password, salt, n, p, r);
            from = SCRYPT_LEN;
        } else {
            key = Arrays.copyOf(Arrays.copyOf(sha512(password), 32), 32);
            from = 0;
        }
        byte[] nonce = Arrays.copyOfRange(blob, from, from + NONCE_LEN);
        byte[] box = Arrays.copyOfRange(blob, from + NONCE_LEN, blob.length);
        byte[] body = SecretBox.open(box, key, nonce);
        if (body == null) throw new IllegalArgumentException("wrong password (keystore did not open)");
        int hdr = indexOf(body, PAIR_HDR);
        if (hdr < 0) throw new IllegalArgumentException("invalid encoding header in keystore body");
        int secStart = hdr + PAIR_HDR.length;
        int div = indexOf(body, PAIR_DIV, secStart);
        if (div < 0) throw new IllegalArgumentException("invalid divider in keystore body");
        byte[] secret = Arrays.copyOfRange(body, secStart, div);
        byte[] pub = Arrays.copyOfRange(body, div + PAIR_DIV.length, div + PAIR_DIV.length + 32);
        if (secret.length != 64 && secret.length != 32) throw new IllegalArgumentException("unexpected secret length " + secret.length);
        return new Pair(secret, pub);
    }

    private static byte[] sha512(String s) {
        java.security.MessageDigest md;
        try { md = java.security.MessageDigest.getInstance("SHA-512"); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        return md.digest(s.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] scryptKey(String password, byte[] salt, int n, int p, int r) {
        try {
            byte[] out = SCrypt.scrypt(password.getBytes(StandardCharsets.UTF_8), salt, n, r, p, 64);
            return Arrays.copyOf(out, 32);
        } catch (Exception e) {
            throw new IllegalStateException("scrypt failed", e);
        }
    }

    private static void putU32LE(byte[] b, int off, int v) {
        b[off] = (byte) v; b[off + 1] = (byte) (v >>> 8); b[off + 2] = (byte) (v >>> 16); b[off + 3] = (byte) (v >>> 24);
    }

    private static int readU32LE(byte[] b, int off) {
        return (b[off] & 0xFF) | (b[off + 1] & 0xFF) << 8 | (b[off + 2] & 0xFF) << 16 | (b[off + 3] & 0xFF) << 24;
    }

    private static int indexOf(byte[] data, byte[] pat) { return indexOf(data, pat, 0); }

    private static int indexOf(byte[] data, byte[] pat, int from) {
        outer:
        for (int i = from; i <= data.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) if (data[i + j] != pat[j]) continue outer;
            return i;
        }
        return -1;
    }
}
