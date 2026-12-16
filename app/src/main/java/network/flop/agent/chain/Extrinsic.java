package network.flop.agent.chain;

import network.flop.agent.crypto.Hashing;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.sign.KeyPair;
import network.flop.agent.scale.ScaleWriter;

import java.math.BigInteger;

/**
 * Substrate extrinsic V4 (signed, sr25519) — byte-exact with @polkadot/types:
 *
 * payload = call ‖ era ‖ nonce(compact) ‖ tip(compact) ‖ specVersion(u32) ‖
 *           transactionVersion(u32) ‖ genesisHash ‖ blockHash ‖ metadataHash(0x00 None)
 * (payload > 256 bytes → signed as blake2b-256 of it)
 * extrinsic = compact(len) ‖ 0x84 ‖ 0x00‖signer32 ‖ 0x01‖sig64 ‖ era ‖ nonce ‖ tip ‖ mode(0x00) ‖ call
 */
public final class Extrinsic {
    /** Mortal-era encoding identical to @polkadot/types MortalEra. period must be a power of two in [4, 65536]. */
    public static byte[] mortalEra(int period, long currentBlock) {
        int p = Integer.highestOneBit(Math.max(4, Math.min(1 << 16, period)));
        long phase = currentBlock % p;
        int trailing = Integer.numberOfTrailingZeros(p);
        int first = Math.min(15, Math.max(1, trailing - 1));
        int qf = Math.max(p >> 12, 1);
        int encoded = first + (int) ((phase / qf) << 4);
        return new byte[]{(byte) (encoded & 0xFF), (byte) ((encoded >> 8) & 0xFF)};
    }

    public static byte[] immortalEra() { return new byte[]{0}; }

    /** The signing payload (exactly what polkadot-js signs): call ‖ era ‖ nonce ‖ tip ‖ mode(0) ‖ specVersion ‖ txVersion ‖ genesis ‖ blockHash ‖ metadataHash(None). */
    public static byte[] payload(byte[] call, byte[] era, long nonce, BigInteger tip,
                                 int specVersion, int transactionVersion,
                                 byte[] genesisHash, byte[] blockHash) {
        return new ScaleWriter().bytes(call).bytes(era)
                .compact(BigInteger.valueOf(nonce)).compact(tip)
                .u8(0) // CheckMetadataHash explicit mode: disabled
                .u32(specVersion).u32(transactionVersion)
                .hash256(genesisHash).hash256(blockHash)
                .u8(0) // CheckMetadataHash implicit: Option<Hash> = None
                .toBytes();
    }

    /** sr25519 signature over the payload (hashing to blake2b-256 when > 256 bytes, as polkadot does). */
    public static byte[] signPayload(KeyPair signer, byte[] payload) {
        byte[] toSign = payload.length > 256 ? Hashing.blake2b256(payload) : payload;
        return Sr25519.sign(signer, toSign);
    }

    /** Assemble the final signed extrinsic bytes (ready for author_submitExtrinsic). */
    public static byte[] signed(KeyPair signer, byte[] call, byte[] era, long nonce, BigInteger tip,
                                int specVersion, int transactionVersion,
                                byte[] genesisHash, byte[] blockHash, long expectedNonceCheck) {
        byte[] payload = payload(call, era, nonce, tip, specVersion, transactionVersion, genesisHash, blockHash);
        byte[] sig = signPayload(signer, payload);
        return assemble(signer, sig, call, era, nonce, tip);
    }

    public static byte[] assemble(KeyPair signer, byte[] sig, byte[] call, byte[] era, long nonce, BigInteger tip) {
        ScaleWriter body = new ScaleWriter()
                .u8(0x84)                        // signed V4
                .u8(0).hash256(Sr25519.publicKey(signer)) // MultiAddress::Id
                .u8(0x01).bytes(sig)             // signature type sr25519
                .bytes(era)
                .compact(BigInteger.valueOf(nonce))
                .compact(tip)
                .u8(0)                           // CheckMetadataHash mode: disabled
                .bytes(call);
        byte[] b = body.toBytes();
        ScaleWriter out = new ScaleWriter().compact(BigInteger.valueOf(b.length)).bytes(b);
        return out.toBytes();
    }

    /** blake2b-256 of the raw extrinsic bytes (without the compact length prefix) — the transaction hash. */
    public static byte[] txHash(byte[] signedExtrinsic) {
        java.math.BigInteger len = new network.flop.agent.scale.ScaleReader(signedExtrinsic).compact();
        byte[] raw = java.util.Arrays.copyOfRange(signedExtrinsic, signedExtrinsic.length - len.intValueExact(), signedExtrinsic.length);
        return Hashing.blake2b256(raw);
    }
}
