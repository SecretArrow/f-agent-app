package network.flop.agent.wallet;

import java.nio.charset.StandardCharsets;

import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;

import network.flop.agent.crypto.Mnemonic;
import network.flop.agent.crypto.SS58;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.merlin.Transcript;
import network.flop.agent.schnorrkel.sign.ExpansionMode;
import network.flop.agent.schnorrkel.sign.KeyPair;

/**
 * Substrate URI derivation used by wallets.json (flop-testnet):
 *   wallet  = sr25519 addFromUri(`${mnemonic}//${derivation}`)   (derivation == null -> addFromMnemonic)
 *   agent DID = ed25519 from the same mnemonic + path (main.js krEd)
 *
 * sr25519 hard junction: merlin transcript "SchnorrRistrettoHDKD" —
 *   append(sign-bytes, b"") ; append(chain-code, cc) ; append(secret-key, key/8)
 *   challenge("HDKD-hard") -> new mini secret -> Ed25519 expansion.
 * ed25519 hard junction: seed' = blake2b256(compact("Ed25519HDKD") ‖ seed ‖ cc).
 */
public final class SubstrateDerive {
    private SubstrateDerive() {}

    /** The did:key identity of a wallet (ed25519 from the same mnemonic + path). */
    public static final class Did {
        public final byte[] seed32;       // didPrivateKey (hex-encoded in wallets.json)
        public final byte[] publicKey32;   // ed25519 public key
        public final String address;       // SS58 (format 42, ed25519)
        public final String did;           // did:key:z…

        Did(byte[] seed, byte[] pub, String address, String did) {
            this.seed32 = seed;
            this.publicKey32 = pub;
            this.address = address;
            this.did = did;
        }
    }

    // ---------------- sr25519 (wallet) ----------------

    /** Mini secret of a BIP39 mnemonic (substrate default, no passphrase). */
    public static byte[] miniSecret(String mnemonic) {
        return Mnemonic.toSeed(mnemonic, "");
    }

    public static KeyPair sr25519FromUri(String mnemonic, Integer derivation) {
        KeyPair root = Sr25519.fromSeed(miniSecret(mnemonic));
        return derivation == null ? root : sr25519HardDerive(root, numericChainCode(derivation));
    }

    public static String sr25519Address(String mnemonic, Integer derivation) {
        return SS58.encode(Sr25519.publicKey(sr25519FromUri(mnemonic, derivation)));
    }

    /** HDKD hard derivation — mirrors @scure/sr25519 HDKD.secretHard. */
    public static KeyPair sr25519HardDerive(KeyPair pair, byte[] chainCode32) {
        if (chainCode32 == null || chainCode32.length != 32)
            throw new IllegalArgumentException("chain code must be 32 bytes");
        try {
            Transcript t = Transcript.createTranscript(utf8("SchnorrRistrettoHDKD"));
            t.append_message(utf8("sign-bytes"), new byte[0]);
            t.append_message(utf8("chain-code"), chainCode32);
            t.append_message(utf8("secret-key"), pair.getPrivateKey().getKey());
            byte[] msk = new byte[32];
            t.challenge_bytes(utf8("HDKD-hard"), msk);
            return KeyPair.fromSecretSeed(msk, ExpansionMode.Ed25519);
        } catch (Exception e) {
            throw new IllegalStateException("sr25519 HDKD failed", e);
        }
    }

    /** DeriveJunction chain code for `//n`: LE u256 of n (polkadot bnToU8a LE 256). */
    public static byte[] numericChainCode(long n) {
        byte[] cc = new byte[32];
        for (int i = 0; i < 8; i++) cc[i] = (byte) (n >>> (8 * i));
        return cc;
    }

    // ---------------- ed25519 (DID) ----------------

    public static Did ed25519FromUri(String mnemonic, Integer derivation) {
        byte[] seed = miniSecret(mnemonic);
        if (derivation != null) seed = ed25519HardDeriveSeed(seed, numericChainCode(derivation));
        return ed25519FromSeed(seed);
    }

    public static Did ed25519FromSeed(byte[] seed32) {
        Ed25519PrivateKeyParameters priv = new Ed25519PrivateKeyParameters(seed32, 0);
        Ed25519PublicKeyParameters pub = priv.generatePublicKey();
        byte[] pub32 = pub.getEncoded();
        return new Did(seed32, pub32, SS58.encode(pub32), didKeyFromEd25519Public(pub32));
    }

    /** seed' = blake2b256(compactAddLength("Ed25519HDKD") ‖ seed ‖ chainCode). */
    public static byte[] ed25519HardDeriveSeed(byte[] seed32, byte[] chainCode32) {
        byte[] label = scaleCompact(utf8("Ed25519HDKD"));
        byte[] in = new byte[label.length + seed32.length + chainCode32.length];
        System.arraycopy(label, 0, in, 0, label.length);
        System.arraycopy(seed32, 0, in, label.length, seed32.length);
        System.arraycopy(chainCode32, 0, in, label.length + seed32.length, chainCode32.length);
        return blake2b256(in);
    }

    /** did:key:z + base58btc(multicodec 0xed 0x01 ‖ public key). */
    public static String didKeyFromEd25519Public(byte[] pub32) {
        byte[] mc = new byte[2 + pub32.length];
        mc[0] = (byte) 0xed;
        mc[1] = 0x01;
        System.arraycopy(pub32, 0, mc, 2, pub32.length);
        return "did:key:z" + SS58.base58Encode(mc);
    }

    // ---------------- helpers ----------------

    static byte[] scaleCompact(byte[] data) {
        if (data.length < 64) {
            byte[] out = new byte[1 + data.length];
            out[0] = (byte) (data.length << 2);
            System.arraycopy(data, 0, out, 1, data.length);
            return out;
        }
        if (data.length < 16384) {
            int v = (data.length << 2) | 0b01;
            byte[] out = new byte[2 + data.length];
            out[0] = (byte) (v & 0xFF);
            out[1] = (byte) ((v >> 8) & 0xFF);
            System.arraycopy(data, 0, out, 2, data.length);
            return out;
        }
        byte[] out = new byte[4 + data.length];
        out[0] = (byte) ((data.length << 2) | 0b10);
        System.arraycopy(data, 0, out, 4, data.length);
        return out;
    }

    static byte[] blake2b256(byte[] in) {
        Blake2bDigest d = new Blake2bDigest(256);
        d.update(in, 0, in.length);
        byte[] out = new byte[32];
        d.doFinal(out, 0);
        return out;
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
