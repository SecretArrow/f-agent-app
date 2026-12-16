package network.flop.agent.wallet;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Codec for the flop-testnet wallets.json file: a JSON array where each object
 * is one wallet. Secrets ("mnemonic", "didPrivateKey") are AES-256-GCM encrypted
 * per wallet (enc:v2 with the wallet's keystorePassword, or legacy enc:v1 with
 * the FLOP_SECRETS_KEY master key); everything else is plaintext. Import
 * verifies mnemonic → address like recovery.js ("address mismatch wallet #id").
 */
public final class WalletsJson {
    private WalletsJson() {}

    /** One wallets.json entry, decrypted for in-memory use. */
    public static final class Entry {
        public int id;
        public String mnemonicStored;       // exactly as found in the file
        public String mnemonicPlain;         // decrypted BIP39 phrase
        public Integer derivation;           // null = one-seed wallet
        public String address;               // SS58 sr25519 (format 42) — must match mnemonic+derivation
        public String createdAt;
        public String userAgent;
        public String faucetStatus, faucetTxHash, faucetReason, faucetLastAt;
        public Integer faucetHttp, faucetAttempts, faucetRequests;
        public String did, didPublicKey, didAddress, didCreatedAt;
        public String didPrivateKeyStored, didPrivateKeyPlain;
        public String keystorePassword;
        public final List<String> warnings = new ArrayList<>();
    }

    public interface Progress {
        void onProgress(int done, int total);
    }

    // ---------------- import ----------------

    /** Parse + verify a wallets.json array. Throws on any address mismatch (recovery.js semantics). */
    public static List<Entry> parse(String json, String v1MasterKeySpec, Progress progress) throws Exception {
        JSONArray arr;
        try {
            arr = new JSONArray(json);
        } catch (Exception e) {
            throw new IllegalArgumentException("not a wallets.json file — expected a JSON array");
        }
        byte[] v1Master = v1MasterKeySpec == null || v1MasterKeySpec.trim().isEmpty()
                ? null : WalletsCrypto.v1MasterKey(v1MasterKeySpec.trim());
        List<Entry> out = new ArrayList<>(arr.length());
        for (int i = 0; i < arr.length(); i++) {
            JSONObject w = arr.getJSONObject(i);
            Entry e = new Entry();
            e.id = w.optInt("id", i + 1);

            String ks = optString(w, "keystorePassword");
            if (ks == null || ks.isEmpty())
                throw bad(e, "missing keystorePassword (required to decrypt mnemonic/didPrivateKey)");
            if (ks.startsWith(WalletsCrypto.V1_PREFIX)) {
                if (v1Master == null)
                    throw bad(e, "keystorePassword is enc:v1 — enter FLOP_SECRETS_KEY to import this file");
                ks = WalletsCrypto.decrypt(ks, null, v1Master);
            }
            e.keystorePassword = ks;

            String m = optString(w, "mnemonic");
            if (m == null || m.isEmpty()) throw bad(e, "missing mnemonic");
            e.mnemonicStored = m;
            e.mnemonicPlain = WalletsCrypto.decrypt(m, e.keystorePassword, v1Master);
            if (!network.flop.agent.crypto.Mnemonic.isValid(e.mnemonicPlain))
                throw bad(e, "decrypted mnemonic is not a valid BIP39 phrase (wrong keystorePassword?)");

            e.derivation = w.isNull("derivation") ? null : w.getInt("derivation");
            e.address = optString(w, "address");
            if (e.address == null || e.address.isEmpty()) throw bad(e, "missing address");
            e.createdAt = optString(w, "createdAt");
            e.userAgent = optString(w, "userAgent");

            // faucet bookkeeping (any value allowed — never affects signatures)
            e.faucetStatus = optString(w, "faucetStatus");
            e.faucetTxHash = optString(w, "faucetTxHash");
            e.faucetReason = optString(w, "faucetReason");
            e.faucetLastAt = optString(w, "faucetLastAt");
            e.faucetHttp = optInteger(w, "faucetHttp");
            e.faucetAttempts = optInteger(w, "faucetAttempts");
            e.faucetRequests = optInteger(w, "faucetRequests");

            // DID identity (ed25519 from the same mnemonic + path)
            e.did = optString(w, "did");
            e.didPublicKey = optString(w, "didPublicKey");
            e.didAddress = optString(w, "didAddress");
            e.didCreatedAt = optString(w, "didCreatedAt");
            e.didPrivateKeyStored = optString(w, "didPrivateKey");
            if (e.didPrivateKeyStored != null)
                e.didPrivateKeyPlain = WalletsCrypto.decrypt(e.didPrivateKeyStored, e.keystorePassword, v1Master);

            // address check is mandatory and fatal (recovery.js: "address mismatch wallet #id")
            String derived = SubstrateDerive.sr25519Address(e.mnemonicPlain, e.derivation);
            if (!derived.equals(e.address))
                throw bad(e, "address mismatch wallet #" + e.id
                        + " — expected " + derived + ", file says " + e.address);

            // DID consistency: warn-only (mnemonic↔address is the hard guarantee)
            if (e.did != null || e.didAddress != null || e.didPublicKey != null) {
                SubstrateDerive.Did d = SubstrateDerive.ed25519FromUri(e.mnemonicPlain, e.derivation);
                if (e.didPublicKey != null && !sameHex(e.didPublicKey, "0x" + WalletsCrypto.toHex(d.publicKey32)))
                    e.warnings.add("didPublicKey does not match the derived key");
                if (e.didAddress != null && !e.didAddress.equals(d.address))
                    e.warnings.add("didAddress does not match the derived key");
                if (e.did != null && !e.did.equals(d.did))
                    e.warnings.add("did does not match the derived key");
                if (e.didPrivateKeyPlain != null && !sameHex(e.didPrivateKeyPlain, "0x" + WalletsCrypto.toHex(d.seed32)))
                    e.warnings.add("didPrivateKey does not match the derived key");
            }
            out.add(e);
            if (progress != null) progress.onProgress(i + 1, arr.length());
        }
        return out;
    }

    // ---------------- export ----------------

    /**
     * Serialize entries back into wallets.json form: mnemonic/didPrivateKey
     * encrypted enc:v2 with each wallet's keystorePassword, DID auto-filled
     * (DID_AUTOGEN=true) when the mnemonic is known, faucet fields preserved.
     */
    public static String export(List<Entry> entries) {
        try {
            JSONArray arr = new JSONArray();
            for (Entry e : entries) arr.put(toStorageObject(e));
            return arr.toString(2);
        } catch (Exception e) {
            throw new IllegalStateException("wallets.json export failed", e);
        }
    }

    static JSONObject toStorageObject(Entry e) throws Exception {
        String ks = (e.keystorePassword != null && WalletsCrypto.isHex64(e.keystorePassword))
                ? e.keystorePassword : WalletsCrypto.randomKeystorePassword();
        JSONObject o = new JSONObject();
        o.put("id", e.id);
        String mnemonic;
        if (e.mnemonicPlain != null) mnemonic = WalletsCrypto.encryptV2(e.mnemonicPlain, ks);
        else if (WalletsCrypto.isEncrypted(e.mnemonicStored) && e.mnemonicStored.startsWith(WalletsCrypto.V2_PREFIX))
            mnemonic = e.mnemonicStored; // already enc:v2 — keep as-is
        else if (e.mnemonicStored != null) mnemonic = WalletsCrypto.encryptV2(e.mnemonicStored, ks);
        else throw new IllegalStateException("wallet #" + e.id + " has no mnemonic to export");
        o.put("mnemonic", mnemonic);
        o.put("derivation", e.derivation == null ? JSONObject.NULL : (Object) e.derivation);
        o.put("address", e.address);
        o.put("createdAt", e.createdAt != null ? e.createdAt : nowIso());
        if (e.userAgent != null) o.put("userAgent", e.userAgent);
        if (e.faucetStatus != null) {
            o.put("faucetStatus", e.faucetStatus);
            o.put("faucetTxHash", e.faucetTxHash == null ? JSONObject.NULL : (Object) e.faucetTxHash);
            o.put("faucetHttp", e.faucetHttp == null ? JSONObject.NULL : (Object) e.faucetHttp);
            o.put("faucetReason", e.faucetReason == null ? JSONObject.NULL : (Object) e.faucetReason);
            o.put("faucetAttempts", e.faucetAttempts == null ? JSONObject.NULL : (Object) e.faucetAttempts);
            o.put("faucetRequests", e.faucetRequests == null ? JSONObject.NULL : (Object) e.faucetRequests);
            o.put("faucetLastAt", e.faucetLastAt == null ? JSONObject.NULL : (Object) e.faucetLastAt);
        }
        // DID: auto-generate from mnemonic+path when possible (DID_AUTOGEN=true, DID_STORE_PRIVATE_KEY=true)
        if (e.mnemonicPlain != null) {
            SubstrateDerive.Did d = SubstrateDerive.ed25519FromUri(e.mnemonicPlain, e.derivation);
            o.put("did", d.did);
            o.put("didPublicKey", "0x" + WalletsCrypto.toHex(d.publicKey32));
            o.put("didAddress", d.address);
            o.put("didCreatedAt", e.didCreatedAt != null ? e.didCreatedAt : nowIso());
            String seedHex = e.didPrivateKeyPlain != null && sameHex(e.didPrivateKeyPlain, "0x" + WalletsCrypto.toHex(d.seed32))
                    ? e.didPrivateKeyPlain : "0x" + WalletsCrypto.toHex(d.seed32);
            o.put("didPrivateKey", WalletsCrypto.encryptV2(strip0x(seedHex), ks));
        } else {
            if (e.did != null) o.put("did", e.did);
            if (e.didPublicKey != null) o.put("didPublicKey", e.didPublicKey);
            if (e.didAddress != null) o.put("didAddress", e.didAddress);
            if (e.didCreatedAt != null) o.put("didCreatedAt", e.didCreatedAt);
            if (e.didPrivateKeyStored != null)
                o.put("didPrivateKey", e.didPrivateKeyStored.startsWith(WalletsCrypto.V2_PREFIX)
                        ? e.didPrivateKeyStored
                        : (e.didPrivateKeyPlain != null ? WalletsCrypto.encryptV2(strip0x(e.didPrivateKeyPlain), ks) : e.didPrivateKeyStored));
        }
        o.put("keystorePassword", ks);
        return o;
    }

    // ---------------- helpers ----------------

    static IllegalArgumentException bad(Entry e, String why) {
        return new IllegalArgumentException("wallet #" + e.id + ": " + why);
    }

    static String optString(JSONObject o, String key) {
        return o.isNull(key) ? null : o.optString(key, null);
    }

    static Integer optInteger(JSONObject o, String key) throws org.json.JSONException {
        return o.isNull(key) ? null : o.getInt(key);
    }

    static boolean sameHex(String a, String b) {
        if (a == null || b == null) return false;
        return strip0x(a).equalsIgnoreCase(strip0x(b));
    }

    static String strip0x(String s) {
        return s.startsWith("0x") || s.startsWith("0X") ? s.substring(2) : s;
    }

    static String nowIso() {
        return java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
                .withZone(java.time.ZoneOffset.UTC).format(java.time.Instant.now());
    }
}
