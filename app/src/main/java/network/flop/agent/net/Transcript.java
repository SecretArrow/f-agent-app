package network.flop.agent.net;

import network.flop.agent.crypto.Hashing;
import network.flop.agent.crypto.Hex;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * Canonical transcript primitives for pallet_compute_channel — byte-identical to
 * the on-chain verifier and the TS SDK (transcript.js): leaf preimages, merkle
 * accumulator with duplicate-last convention, receipt/ack messages, channel-id
 * derivation and turn-evidence hash.
 */
public final class Transcript {
    private static final byte[] CHANNEL_ID_DOMAIN = Hex.utf8("FLOP/COMPUTE_CHANNEL/ID");
    private static final byte[] RECEIPT_DOMAIN = Hex.utf8("FLOP/COMPUTE_CHANNEL/RECEIPT");
    private static final byte[] TURN_EVIDENCE_V1 = Hex.utf8("FLOP_CHAT_TURN_EVIDENCE_V1");
    private static final SecureRandom RNG = new SecureRandom();

    private Transcript() {}

    public static byte[] blake2b256(byte[]... parts) { return Hashing.blake2b256(parts); }

    static byte[] u32le(int n) {
        return new byte[]{(byte) n, (byte) (n >>> 8), (byte) (n >>> 16), (byte) (n >>> 24)};
    }

    static byte[] u64le(BigInteger n) { return fixedLe(n, 8); }

    static byte[] u128le(BigInteger n) { return fixedLe(n, 16); }

    private static byte[] fixedLe(BigInteger n, int bytes) {
        byte[] b = new byte[bytes];
        for (int i = 0; i < bytes; i++) b[i] = n.shiftRight(8 * i).and(BigInteger.valueOf(0xFF)).byteValue();
        return b;
    }

    public static byte[] channelIdV1(byte[] genesis, byte[] agent, byte[] miner, BigInteger nonce) {
        return blake2b256(CHANNEL_ID_DOMAIN, new byte[]{1}, genesis, agent, miner, u64le(nonce));
    }

    /**
     * Per-turn leaf the enclave signs:
     * V0: channel ‖ turnIdx ‖ hIn ‖ hOut ‖ gN
     * V1: + minerRecvMs ‖ minerDoneMs ‖ latencyMs
     * V2: + decodePolicyHash after gN
     * V3: + hIds ‖ toplocCommitmentHash after decodePolicyHash
     */
    public static byte[] leaf(int version, byte[] channelId, long turnIndex, byte[] hIn, byte[] hOut,
                              BigInteger gN, byte[] decodePolicyHash, byte[] hIds, byte[] toplocCommitmentHash,
                              BigInteger minerRecvMs, BigInteger minerDoneMs, BigInteger latencyMs) {
        byte[] zero = new byte[32];
        byte[] policy = decodePolicyHash == null ? zero : decodePolicyHash;
        byte[] hids = hIds == null ? zero : hIds;
        byte[] toploc = toplocCommitmentHash == null ? zero : toplocCommitmentHash;
        switch (version) {
            case 0: return blake2b256(channelId, u32le((int) turnIndex), hIn, hOut, u128le(gN));
            case 1: return blake2b256(channelId, u32le((int) turnIndex), hIn, hOut, u128le(gN),
                    u64le(minerRecvMs), u64le(minerDoneMs), u64le(latencyMs));
            case 2: return blake2b256(channelId, u32le((int) turnIndex), hIn, hOut, u128le(gN),
                    policy, u64le(minerRecvMs), u64le(minerDoneMs), u64le(latencyMs));
            case 3: return blake2b256(channelId, u32le((int) turnIndex), hIn, hOut, u128le(gN),
                    policy, hids, toploc, u64le(minerRecvMs), u64le(minerDoneMs), u64le(latencyMs));
            default: throw new IllegalArgumentException("unknown leaf version " + version);
        }
    }

    /** Agent per-turn ack preimage: channel ‖ turnIdx ‖ leafHash ‖ sendMs ‖ recvMs. */
    public static byte[] turnAckMessage(byte[] channelId, long turnIndex, byte[] leafHash,
                                         BigInteger agentSendMs, BigInteger agentRecvMs) {
        return Hex.concat(channelId, u32le((int) turnIndex), leafHash, u64le(agentSendMs), u64le(agentRecvMs));
    }

    /** Agent receipt preimage: domain ‖ version(1) ‖ channel ‖ finalRoot ‖ aggregateGn ‖ payable. */
    public static byte[] receiptMessage(byte[] channelId, byte[] finalRoot, BigInteger aggregateGn, BigInteger payable) {
        return Hex.concat(RECEIPT_DOMAIN, new byte[]{1}, channelId, finalRoot, u128le(aggregateGn), u128le(payable));
    }

    /** Two-part tariff: BasePerTurn·turns + pricePerGn·ΣG_n. */
    public static BigInteger forceSettlePayable(long basePerTurn, int turnCount, BigInteger aggregateGn, BigInteger pricePerGn) {
        return BigInteger.valueOf(basePerTurn).multiply(BigInteger.valueOf(turnCount))
                .add(pricePerGn.multiply(aggregateGn));
    }

    /** Provider-grade terminal evidence preimage (h_out). */
    public static byte[] turnEvidenceHash(byte[] output, BigInteger promptTokens, BigInteger completionTokens,
                                           String finishReason, ModelIdentity identity) {
        return blake2b256(TURN_EVIDENCE_V1,
                lenPrefixed(output), u64le(promptTokens), u64le(completionTokens),
                utf8Prefixed(finishReason),
                utf8Prefixed(identity.requestedSlug),
                utf8Prefixed(identity.registryModel),
                utf8Prefixed(identity.registryVersion),
                identity.modelHash,
                new byte[]{(byte) identity.precision},
                identity.decodePolicyHash,
                identity.measuredRoot,
                utf8Prefixed(identity.backendModelName == null ? "" : identity.backendModelName));
    }

    private static byte[] lenPrefixed(byte[] data) {
        return Hex.concat(u32le(data.length), data);
    }

    private static byte[] utf8Prefixed(String s) { return lenPrefixed(s.getBytes(StandardCharsets.UTF_8)); }

    public static String sha256Hex(byte[] data) {
        return Hex.encode(Hashing.sha256(data));
    }

    /** Append-only merkle accumulator over per-turn leaves (odd → duplicate last). */
    public static class MerkleAccumulator {
        private final List<byte[]> leaves = new ArrayList<>();

        public byte[] push(byte[] leaf) {
            leaves.add(leaf);
            return root();
        }

        public int size() { return leaves.size(); }

        public byte[] root() {
            if (leaves.isEmpty()) return new byte[32];
            return build(0).root;
        }

        public List<network.flop.agent.chain.Calls.MerkleNode> proof(int index) {
            List<network.flop.agent.chain.Calls.MerkleNode> path = new ArrayList<>();
            List<byte[]> level = new ArrayList<>(leaves);
            int idx = index;
            while (level.size() > 1) {
                if (level.size() % 2 != 0) level.add(level.get(level.size() - 1));
                int siblingIdx = idx % 2 == 0 ? idx + 1 : idx - 1;
                boolean siblingIsLeft = idx % 2 != 0;
                path.add(new network.flop.agent.chain.Calls.MerkleNode(level.get(siblingIdx), siblingIsLeft));
                List<byte[]> next = new ArrayList<>();
                for (int i = 0; i < level.size(); i += 2)
                    next.add(Hashing.blake2b256(level.get(i), level.get(i + 1)));
                level = next;
                idx /= 2;
            }
            return path;
        }

        private static class Build {
            byte[] root;
        }

        private Build build(int index) {
            List<byte[]> level = new ArrayList<>(leaves);
            int idx = index;
            while (level.size() > 1) {
                if (level.size() % 2 != 0) level.add(level.get(level.size() - 1));
                List<byte[]> next = new ArrayList<>();
                for (int i = 0; i < level.size(); i += 2)
                    next.add(Hashing.blake2b256(level.get(i), level.get(i + 1)));
                level = next;
                idx /= 2;
            }
            Build b = new Build();
            b.root = level.get(0);
            return b;
        }
    }

    public static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    /** Model identity as advertised by the miner and committed on-chain. */
    public static class ModelIdentity {
        public String requestedSlug, registryModel, registryVersion, backendModelName;
        public byte[] modelHash, decodePolicyHash, measuredRoot;
        public int precision;
    }
}
