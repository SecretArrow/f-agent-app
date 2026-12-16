package network.flop.agent;

import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.KeystoreCodec;
import network.flop.agent.crypto.SS58;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.crypto.Hashing;
import network.flop.agent.schnorrkel.sign.KeyPair;

import org.json.JSONObject;

import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/** Local (non-Android) verification harness against polkadot-generated ground-truth vectors. */
public final class VectorTest {
    static int pass = 0, fail = 0;

    static void check(String name, Object expected, Object actual) {
        boolean ok = String.valueOf(expected).equals(String.valueOf(actual));
        System.out.println((ok ? "PASS " : "FAIL ") + name + (ok ? "" : "  expected=" + expected + " actual=" + actual));
        if (ok) pass++; else fail++;
    }

    public static void main(String[] args) throws Exception {
        String vectors = new String(Files.readAllBytes(Paths.get("/tmp/flop_vectors.json")), StandardCharsets.UTF_8);
        JSONObject v = new JSONObject(vectors);

        // 1. sr25519 keypair from seed
        JSONObject sr = v.getJSONObject("sr");
        byte[] seed = Hex.decode(sr.getString("seed"));
        KeyPair kp = Sr25519.fromSeed(seed);
        check("sr.pubkey", sr.getString("publicKey"), Hex.toHex0x(Sr25519.publicKey(kp)));

        // 2. signatures — schnorrkel nonces are RNG-mixed (like the Rust reference), so
        // bytes differ per run; the real check is that each signature VERIFIES and that
        // polkadot's signature also verifies under our implementation.
        for (int i = 0; i < sr.getJSONArray("signs").length(); i++) {
            JSONObject s = sr.getJSONArray("signs").getJSONObject(i);
            byte[] msg = Hex.decode(s.getString("msgHex"));
            byte[] sig = Sr25519.sign(kp, msg);
            check("sr.sign.verifies[" + i + "]", true, Sr25519.verify(Sr25519.publicKey(kp), msg, sig));
            check("sr.sign.polkadot-sig-verifies[" + i + "]", true, Sr25519.verify(Sr25519.publicKey(kp), msg, Hex.decode(s.getString("sigHex"))));
        }

        // 3. mnemonic → mini secret
        JSONObject mn = v.getJSONObject("srMnemonic");
        // wordlist load: read asset file directly
        network.flop.agent.crypto.Mnemonic.load(new InputStreamReader(new FileInputStream(
                "/home/z/my-project/f-agent-app/app/src/main/assets/bip39_english.txt"), StandardCharsets.UTF_8));
        byte[] mini = network.flop.agent.crypto.Mnemonic.toSeed(mn.getString("mnemonic"), "");
        check("mnemonic.miniSecret", mn.getString("miniSecret"), Hex.toHex0x(mini));
        KeyPair kp2 = Sr25519.fromSeed(mini);
        check("mnemonic.pubkey", mn.getString("publicKey"), Hex.toHex0x(Sr25519.publicKey(kp2)));
        check("mnemonic.address", v.getJSONObject("ss58Mnemonic").getString("address"), SS58.encode(Sr25519.publicKey(kp2)));

        // 4. SS58
        check("ss58.address", v.getJSONObject("ss58").getString("address"), SS58.encode(Sr25519.publicKey(kp)));
        check("ss58.decode", Hex.toHex0x(Sr25519.publicKey(kp)), Hex.toHex0x(SS58.decode(v.getJSONObject("ss58").getString("address"))));

        // 5. blake leaf vector
        JSONObject bl = v.getJSONObject("blake");
        byte[] chId = Hex.decode("0x" + "22".repeat(32));
        byte[] hIn = Hex.decode(bl.getString("hIn"));
        byte[] leaf = Hashing.blake2b256(chId, new byte[4], hIn);
        check("blake.leaf", bl.getString("leaf"), Hex.toHex0x(leaf));

        // 6. keystore round-trip against polkadot-generated JSON
        JSONObject ks = v.getJSONObject("keystore");
        Pair round = decrypt(ks, "flop-app-test-pass");
        check("keystore.pub", sr.getString("publicKey"), Hex.toHex0x(round.publicKey32));

        // 5b. encrypt with our code then decrypt with the same code
        KeyPair encKp = Sr25519.fromSeed(seed);
        byte[] secret64 = kpSecret(kp);
        JSONObject mine = KeystoreCodec.encode(v.getJSONObject("ss58").getString("address"), "sr25519", secret64, Sr25519.publicKey(encKp), "strong-pass-123");
        KeystoreCodec.Pair back = KeystoreCodec.decode(mine, "strong-pass-123");
        check("keystore.rt.secret", Hex.toHex0x(secret64), Hex.toHex0x(back.secret64));
        check("keystore.rt.pub", Hex.toHex0x(Sr25519.publicKey(encKp)), Hex.toHex0x(back.publicKey32));
        try {
            KeystoreCodec.decode(mine, "wrong-pass");
            check("keystore.wrongpass", "throw", "no-throw");
        } catch (Exception e) {
            check("keystore.wrongpass", "throw", "throw");
        }

        System.out.println("\n" + pass + " passed, " + fail + " failed");
        if (fail > 0) System.exit(1);
    }

    static class Pair {
        byte[] secret64; byte[] publicKey32;
        Pair(byte[] s, byte[] p) { secret64 = s; publicKey32 = p; }
    }

    static Pair decrypt(JSONObject ks, String pass) throws Exception {
        KeystoreCodec.Pair p = KeystoreCodec.decode(ks, pass);
        return new Pair(p.secret64, p.publicKey32);
    }

    static byte[] kpSecret(KeyPair kp) {
        // key(32 after cofactor division) ++ nonce(32) — as the polkadot keystore stores
        return Hex.concat(kp.getPrivateKey().getKey(), kp.getPrivateKey().getNonce());
    }
}
