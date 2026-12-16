package network.flop.agent.crypto;

import cafe.cryptography.curve25519.CompressedRistretto;
import cafe.cryptography.curve25519.InvalidEncodingException;
import network.flop.agent.schnorrkel.sign.ExpansionMode;
import network.flop.agent.schnorrkel.sign.KeyPair;
import network.flop.agent.schnorrkel.sign.PrivateKey;
import network.flop.agent.schnorrkel.sign.PublicKey;
import network.flop.agent.schnorrkel.sign.Signature;
import network.flop.agent.schnorrkel.sign.SigningContext;
import network.flop.agent.schnorrkel.sign.SigningTranscript;

import java.security.SecureRandom;

/**
 * sr25519 (schnorrkel / Ristretto x25519) helper matching @polkadot/util-crypto:
 * signatures use the substrate signing context b"substrate".
 */
public final class Sr25519 {
    private static final byte[] SUBSTRATE_CTX = Hex.utf8("substrate");
    private static final SecureRandom RNG = new SecureRandom();

    private Sr25519() {}

    /** New keypair from a 32-byte mini secret seed (Ed25519 expansion, as substrate). */
    public static KeyPair fromSeed(byte[] seed32) {
        return KeyPair.fromSecretSeed(seed32, ExpansionMode.Ed25519);
    }

    /** Rebuild a keypair from the polkadot keystore secret (key ‖ nonce, 64 bytes) + public key. */
    public static KeyPair fromSecret64(byte[] secret64, byte[] publicKey32) {
        byte[] key = new byte[32], nonce = new byte[32];
        System.arraycopy(secret64, 0, key, 0, 32);
        System.arraycopy(secret64, 32, nonce, 0, 32);
        try {
            PublicKey pub = new PublicKey(new CompressedRistretto(publicKey32).decompress());
            return new KeyPair(pub, new PrivateKey(key, nonce));
        } catch (InvalidEncodingException e) {
            throw new IllegalArgumentException("invalid public key", e);
        }
    }

    public static byte[] publicKey(KeyPair kp) { return kp.getPublicKey().toPublicKey(); }

    /** Sign a message under the substrate context (what the FLOP pallet and faucet verify). */
    public static byte[] sign(KeyPair kp, byte[] message) {
        try {
            SigningContext ctx = SigningContext.createSigningContext(SUBSTRATE_CTX);
            SigningTranscript t = ctx.bytes(message);
            return kp.sign(t).to_bytes();
        } catch (Exception e) {
            throw new IllegalStateException("sr25519 sign failed", e);
        }
    }

    /** Verify an sr25519 signature under the substrate context. */
    public static boolean verify(byte[] publicKey32, byte[] message, byte[] signature64) {
        try {
            KeyPair pub = KeyPair.fromPublicKey(publicKey32);
            SigningContext ctx = SigningContext.createSigningContext(SUBSTRATE_CTX);
            SigningTranscript t = ctx.bytes(message);
            return pub.verify(t, signature64);
        } catch (Exception e) {
            return false;
        }
    }

    /** Parse signature bytes (checks the schnorrkel marker bit like the Rust SDK). */
    public static Signature parseSignature(byte[] sig64) throws Exception {
        return Signature.from_bytes(sig64);
    }

    public static byte[] randomSeed() {
        byte[] seed = new byte[32];
        RNG.nextBytes(seed);
        return seed;
    }
}
