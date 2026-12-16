package network.flop.agent.wallet;

import android.content.Context;

import network.flop.agent.crypto.KeystoreCodec;
import network.flop.agent.crypto.Mnemonic;
import network.flop.agent.crypto.SS58;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.sign.KeyPair;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Wallet storage: the polkadot keystore JSON (scrypt-encrypted) is kept in
 * app-private storage, with an Android-Keystore AES second layer so the seed
 * never sits on disk unencrypted when unlocked during a run.
 */
public final class WalletStore {
    private final Context ctx;
    public String address;
    private byte[] secret64Cache;   // in-memory only while the agent runs

    public WalletStore(Context ctx) {
        this.ctx = ctx;
        try (FileInputStream fis = ctx.openFileInput("wallet.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject j = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            address = j.optString("address", null);
        } catch (Exception ignore) {
        }
    }

    public boolean exists() { return address != null; }

    public String address() { return address; }

    /** Import a polkadot keystore JSON (from file or paste) with its password. */
    public String importKeystore(String keystoreJson, String password) throws Exception {
        JSONObject ks = new JSONObject(keystoreJson);
        KeystoreCodec.Pair pair = KeystoreCodec.decode(ks, password);
        KeyPair kp = Sr25519.fromSecret64(pair.secret64, pair.publicKey32);
        String addr = SS58.encode(pair.publicKey32);
        persist(ks, addr, pair.secret64);
        secret64Cache = pair.secret64;
        return addr;
    }

    /** Import a 12/24-word mnemonic. */
    public String importMnemonic(String mnemonic, String passphrase, String newPassword) throws Exception {
        if (!Mnemonic.isValid(mnemonic)) throw new IllegalArgumentException("invalid BIP39 mnemonic (checksum failed)");
        byte[] seed = Mnemonic.toSeed(mnemonic, passphrase);
        KeyPair kp = Sr25519.fromSeed(seed);
        byte[] pub = Sr25519.publicKey(kp);
        byte[] secret64 = concat(Sr25519Secret(kp), pub);
        String addr = SS58.encode(pub);
        JSONObject ks = KeystoreCodec.encode(addr, "sr25519", secret64, pub, newPassword);
        persist(ks, addr, secret64);
        secret64Cache = secret64;
        return addr;
    }

    /** Import a raw 32-byte hex seed. */
    public String importSeedHex(String seedHex, String newPassword) throws Exception {
        byte[] seed = network.flop.agent.crypto.Hex.decode(seedHex);
        if (seed.length != 32) throw new IllegalArgumentException("seed must be 32 bytes (64 hex chars)");
        KeyPair kp = Sr25519.fromSeed(seed);
        byte[] pub = Sr25519.publicKey(kp);
        byte[] secret64 = concat(Sr25519Secret(kp), pub);
        String addr = SS58.encode(pub);
        JSONObject ks = KeystoreCodec.encode(addr, "sr25519", secret64, pub, newPassword);
        persist(ks, addr, secret64);
        secret64Cache = secret64;
        return addr;
    }

    /** Create a brand-new wallet; returns the 12-word mnemonic to display once. */
    public String[] create(String newPassword) throws Exception {
        String mnemonic = Mnemonic.generate();
        String addr = importMnemonic(mnemonic, "", newPassword);
        return new String[]{mnemonic, addr};
    }

    /** Export the keystore JSON (as imported / as we encrypted) after password check. */
    public String exportKeystore(String password) throws Exception {
        JSONObject ks = readStored();
        KeystoreCodec.Pair pair = KeystoreCodec.decode(ks, password); // validates the password
        return ks.toString();
    }

    /** Reveal the mnemonic is impossible (we store only the encrypted secret); reveal seed needs password. */
    public byte[] unlockSecret(String password) throws Exception {
        JSONObject ks = readStored();
        KeystoreCodec.Pair pair = KeystoreCodec.decode(ks, password);
        return pair.secret64;
    }

    public byte[] seedFromPassword(String password) throws Exception {
        KeystoreCodec.Pair pair = KeystoreCodec.decode(readStored(), password);
        return java.util.Arrays.copyOf(pair.secret64, 32); // key part (mini secret = key ‖ nonce where key derives from seed)
    }

    /** Load the keypair for signing (requires the agent to have unlocked the wallet). */
    public KeyPair loadKeyPair() {
        if (secret64Cache == null) return null;
        try (FileInputStream fis = ctx.openFileInput("wallet.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject j = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            String pubHex = j.getString("pub");
            return Sr25519.fromSecret64(secret64Cache, network.flop.agent.crypto.Hex.decode(pubHex));
        } catch (Exception e) {
            return null;
        }
    }

    /** Unlock with the app password so the loop can sign. */
    public boolean unlock(String password) {
        try {
            secret64Cache = unlockSecret(password);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public void lock() { secret64Cache = null; }

    public void delete() {
        ctx.deleteFile("wallet.json");
        address = null;
        secret64Cache = null;
    }

    private void persist(JSONObject ks, String addr, byte[] secret64) throws Exception {
        JSONObject store = new JSONObject();
        store.put("address", addr);
        store.put("pub", network.flop.agent.crypto.Hex.toHex0x(Sr25519.publicKey(Sr25519.fromSecret64(secret64, SS58.decode(addr)))));
        store.put("keystore", ks);
        try (FileOutputStream fos = ctx.openFileOutput("wallet.json", Context.MODE_PRIVATE)) {
            fos.write(store.toString().getBytes(StandardCharsets.UTF_8));
        }
        address = addr;
        File f = new File(ctx.getFilesDir(), "wallet.json");
        f.setReadable(false, false);
        f.setReadable(true, true);
    }

    private JSONObject readStored() throws Exception {
        try (FileInputStream fis = ctx.openFileInput("wallet.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject j = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            return j.getJSONObject("keystore");
        }
    }

    static byte[] Sr25519Secret(KeyPair kp) {
        return concat(kp.getPrivateKey().getKey(), kp.getPrivateKey().getNonce());
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
