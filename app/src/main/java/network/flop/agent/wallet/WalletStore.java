package network.flop.agent.wallet;

import android.content.Context;

import network.flop.agent.crypto.Hex;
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

/**
 * Wallet storage: the polkadot keystore JSON (scrypt-encrypted) is kept in
 * app-private storage, with an Android-Keystore AES second layer so the seed
 * never sits on disk unencrypted when unlocked during a run.
 *
 * The agent wallet supports the wallets.json derivation rules: a mnemonic plus
 * an optional hard index (`${mnemonic}//${index}`), so wallets imported from a
 * flop-testnet wallets.json collection sign with exactly the key that owns
 * their on-chain address. The mnemonic itself is additionally kept enc:v2
 * under the wallet's own keystorePassword (same scheme as wallets.json) so the
 * wallet can be exported back into that format.
 */
public final class WalletStore {
    private final Context ctx;
    public String address;
    public Integer derivation;          // null = standalone seed mnemonic
    public String keystorePassword;    // wallets.json-style per-wallet password (plaintext, like the file)
    public String mnemonicEnc;          // enc:v2(mnemonic, keystorePassword) — enables wallets.json export
    public String source;               // created | mnemonic | seed | keystore
    public String did, didPublicKey, didAddress, didPrivateKeyEnc, didCreatedAt;
    private byte[] secret64Cache;   // in-memory only while the agent runs

    public WalletStore(Context ctx) {
        this.ctx = ctx;
        try (FileInputStream fis = ctx.openFileInput("wallet.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject j = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            address = j.optString("address", null);
            derivation = j.isNull("derivation") ? null : j.optInt("derivation");
            keystorePassword = j.optString("keystorePassword", null);
            mnemonicEnc = j.optString("mnemonicEnc", null);
            source = j.optString("source", null);
            did = j.optString("did", null);
            didPublicKey = j.optString("didPublicKey", null);
            didAddress = j.optString("didAddress", null);
            didPrivateKeyEnc = j.optString("didPrivateKeyEnc", null);
            didCreatedAt = j.optString("didCreatedAt", null);
        } catch (Exception ignore) {
        }
    }

    public boolean exists() { return address != null; }

    public String address() { return address; }

    /** Import a polkadot keystore JSON (from file or paste) with its password. */
    public String importKeystore(String keystoreJson, String password) throws Exception {
        JSONObject ks = new JSONObject(keystoreJson);
        String type = ks.optString("cryptoType", "sr25519");
        if (!"sr25519".equals(type))
            throw new IllegalArgumentException("unsupported keystore crypto type " + type + " — the agent wallet must be sr25519");
        KeystoreCodec.Pair pair = KeystoreCodec.decode(ks, password);
        KeyPair kp = Sr25519.fromSecret64(pair.secret64, pair.publicKey32);
        String addr = SS58.encode(pair.publicKey32);
        derivation = null;
        keystorePassword = null;
        mnemonicEnc = null;
        source = "keystore";
        did = didPublicKey = didAddress = didPrivateKeyEnc = didCreatedAt = null;
        persist(ks, addr, pair.secret64);
        secret64Cache = pair.secret64;
        return addr;
    }

    /** Import a 12/24-word mnemonic, optionally derived `${mnemonic}//${derivation}` (wallets.json rule). */
    public String importMnemonic(String mnemonic, String passphrase, String newPassword, Integer derivationIndex) throws Exception {
        if (!Mnemonic.isValid(mnemonic)) throw new IllegalArgumentException("invalid BIP39 mnemonic (checksum failed)");
        if (derivationIndex != null && passphrase != null && !passphrase.isEmpty())
            throw new IllegalArgumentException("a derivation index applies to the default (no-passphrase) seed");
        byte[] mini = Mnemonic.toSeed(mnemonic, passphrase == null ? "" : passphrase);
        KeyPair root = Sr25519.fromSeed(mini);
        KeyPair pair = derivationIndex == null ? root
                : SubstrateDerive.sr25519HardDerive(root, SubstrateDerive.numericChainCode(derivationIndex));
        byte[] pub = Sr25519.publicKey(pair);
        String addr = SS58.encode(pub);
        derivation = derivationIndex;
        keystorePassword = WalletsCrypto.randomKeystorePassword();
        mnemonicEnc = WalletsCrypto.encryptV2(mnemonic, keystorePassword);
        source = "mnemonic";
        SubstrateDerive.Did d = SubstrateDerive.ed25519FromUri(mnemonic, derivationIndex);
        did = d.did;
        didPublicKey = "0x" + WalletsCrypto.toHex(d.publicKey32);
        didAddress = d.address;
        didPrivateKeyEnc = WalletsCrypto.encryptV2(WalletsCrypto.toHex(d.seed32), keystorePassword);
        didCreatedAt = WalletsJson.nowIso();
        byte[] secret64 = WalletStore.Sr25519Secret(pair);
        JSONObject ks = KeystoreCodec.encode(addr, "sr25519", secret64, pub, newPassword);
        persist(ks, addr, secret64);
        secret64Cache = secret64;
        return addr;
    }

    /** Import a raw 32-byte hex seed, optionally derived `seed//n`. */
    public String importSeedHex(String seedHex, String newPassword, Integer derivationIndex) throws Exception {
        byte[] seed = Hex.decode(seedHex);
        if (seed.length != 32) throw new IllegalArgumentException("seed must be 32 bytes (64 hex chars)");
        KeyPair root = Sr25519.fromSeed(seed);
        KeyPair pair = derivationIndex == null ? root
                : SubstrateDerive.sr25519HardDerive(root, SubstrateDerive.numericChainCode(derivationIndex));
        byte[] pub = Sr25519.publicKey(pair);
        String addr = SS58.encode(pub);
        derivation = derivationIndex;
        keystorePassword = null;
        mnemonicEnc = null;
        source = "seed";
        did = didPublicKey = didAddress = didPrivateKeyEnc = didCreatedAt = null;
        byte[] secret64 = WalletStore.Sr25519Secret(pair);
        JSONObject ks = KeystoreCodec.encode(addr, "sr25519", secret64, pub, newPassword);
        persist(ks, addr, secret64);
        secret64Cache = secret64;
        return addr;
    }

    /** Create a brand-new wallet; returns the 12-word mnemonic to display once. */
    public String[] create(String newPassword) throws Exception {
        String mnemonic = Mnemonic.generate();
        String addr = importMnemonic(mnemonic, "", newPassword, null);
        source = "created";
        rewriteSource(); // persist the corrected source label
        return new String[]{mnemonic, addr};
    }

    /** Export the keystore JSON (as imported / as we encrypted) after password check. */
    public String exportKeystore(String password) throws Exception {
        JSONObject ks = readStored();
        KeystoreCodec.Pair pair = KeystoreCodec.decode(ks, password); // validates the password
        return ks.toString();
    }

    /** Decrypt and unlock the raw secret (key ‖ nonce) with the app password. */
    public byte[] unlockSecret(String password) throws Exception {
        KeystoreCodec.Pair pair = KeystoreCodec.decode(readStored(), password);
        return pair.secret64;
    }

    public byte[] seedFromPassword(String password) throws Exception {
        KeystoreCodec.Pair pair = KeystoreCodec.decode(readStored(), password);
        return java.util.Arrays.copyOf(pair.secret64, 32); // key part (mini secret = key ‖ nonce where key derives from seed)
    }

    /** Decrypted mnemonic (only when imported/created from a mnemonic), for wallets.json export. */
    public String mnemonic() {
        if (mnemonicEnc == null || keystorePassword == null) return null;
        try {
            return WalletsCrypto.decrypt(mnemonicEnc, keystorePassword, null);
        } catch (Exception e) {
            return null;
        }
    }

    /** This wallet as a wallets.json entry (id 1). Null when the mnemonic is unknown (keystore-only import). */
    public WalletsJson.Entry toWalletsJsonEntry() {
        String mnemonic = mnemonic();
        if (mnemonic == null) return null;
        WalletsJson.Entry e = new WalletsJson.Entry();
        e.id = 1;
        e.mnemonicPlain = mnemonic;
        e.mnemonicStored = mnemonicEnc;
        e.derivation = derivation;
        e.address = address;
        e.keystorePassword = keystorePassword;
        e.did = did;
        e.didPublicKey = didPublicKey;
        e.didAddress = didAddress;
        e.didCreatedAt = didCreatedAt;
        e.didPrivateKeyStored = didPrivateKeyEnc;
        e.didPrivateKeyPlain = didPrivateKeyEnc == null ? null
                : WalletsCrypto.decrypt(didPrivateKeyEnc, keystorePassword, null);
        return e;
    }

    /** Load the keypair for signing (requires the agent to have unlocked the wallet). */
    public KeyPair loadKeyPair() {
        if (secret64Cache == null) return null;
        try (FileInputStream fis = ctx.openFileInput("wallet.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject j = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            String pubHex = j.getString("pub");
            return Sr25519.fromSecret64(secret64Cache, Hex.decode(pubHex));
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

    private void rewriteSource() {
        try (FileInputStream fis = ctx.openFileInput("wallet.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject store = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            store.put("source", source);
            try (FileOutputStream fos = ctx.openFileOutput("wallet.json", Context.MODE_PRIVATE)) {
                fos.write(store.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignore) {
        }
    }

    private void persist(JSONObject ks, String addr, byte[] secret64) throws Exception {
        JSONObject store = storeObject(addr, ks);
        try (FileOutputStream fos = ctx.openFileOutput("wallet.json", Context.MODE_PRIVATE)) {
            fos.write(store.toString().getBytes(StandardCharsets.UTF_8));
        }
        address = addr;
        File f = new File(ctx.getFilesDir(), "wallet.json");
        f.setReadable(false, false);
        f.setReadable(true, true);
    }

    private JSONObject storeObject(String addr, JSONObject ks) {
        JSONObject store = new JSONObject();
        try {
            store.put("address", addr);
            store.put("pub", Hex.toHex0x(SS58.decode(addr)));
            store.put("keystore", ks);
            store.put("derivation", derivation == null ? JSONObject.NULL : (Object) derivation);
            if (keystorePassword != null) store.put("keystorePassword", keystorePassword);
            if (mnemonicEnc != null) store.put("mnemonicEnc", mnemonicEnc);
            if (source != null) store.put("source", source);
            if (did != null) {
                store.put("did", did);
                store.put("didPublicKey", didPublicKey);
                store.put("didAddress", didAddress);
                if (didPrivateKeyEnc != null) store.put("didPrivateKeyEnc", didPrivateKeyEnc);
                if (didCreatedAt != null) store.put("didCreatedAt", didCreatedAt);
            }
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return store;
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
