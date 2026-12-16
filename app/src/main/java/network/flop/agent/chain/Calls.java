package network.flop.agent.chain;

import network.flop.agent.crypto.Hex;
import network.flop.agent.scale.ScaleWriter;

import java.math.BigInteger;
import java.util.List;

/**
 * SCALE encodings for the computeChannel / utility / balances calls the agent
 * submits. Call indices pinned from live metadata (pallet computeChannel=103).
 */
public final class Calls {
    public static final int CC = 103;
    public static final int CC_FORCE_OPEN = 9;
    public static final int CC_OPEN_CHANNEL = 0;
    public static final int CC_SETTLE = 2;
    public static final int CC_FORCE_SETTLE = 3;
    public static final int CC_FINALIZE = 4;
    public static final int CC_TIMEOUT = 5;
    public static final int CC_EXPIRE_FORCE_OPEN = 11;
    public static final int CC_TOP_UP = 1;
    public static final int CC_OPEN_WITH_OFFER = 25;
    public static final int CC_OPEN_WITH_PROFILED_OFFER = 52;
    public static final int UTILITY = 30;
    public static final int UTILITY_BATCH_ALL = 2;
    public static final int BALANCES = 4;
    public static final int BALANCES_TRANSFER_KEEP_ALIVE = 3;

    public static class Sla {
        public int maxTurns = 1, maxDuration = 300, reattestEvery = 1;

        public Sla() {}

        public Sla(int turns, int duration, int reattest) { maxTurns = turns; maxDuration = duration; reattestEvery = reattest; }
    }

    public static class Offer {
        public byte[] miner, modelHash, enclaveKey;
        public int precision;
        public BigInteger minEscrow = BigInteger.ZERO;
        public int maxTurns, maxDuration, reattestEvery, capacityHint;
        public long expiry;
        public BigInteger nonce = BigInteger.ZERO;
        public byte[] minerSignature; // 64
        public Integer feeProfile;   // null = none, else u8 (1 = indexed inference)
    }

    private Calls() {}

    public static byte[] forceOpen(byte[] miner, byte[] modelHash, byte[] measuredRoot, byte[] decodePolicyHash,
                                   int precision, byte[] agentKey, Sla sla, BigInteger escrow, BigInteger nonce) {
        ScaleWriter w = new ScaleWriter().u8(CC).u8(CC_FORCE_OPEN)
                .hash256(miner).hash256(modelHash).hash256(measuredRoot).hash256(decodePolicyHash)
                .u8(precision).hash256(agentKey)
                .u32(sla.maxTurns).u32(sla.maxDuration).u32(sla.reattestEvery)
                .u128(escrow).u64(nonce);
        return w.toBytes();
    }

    public static byte[] openChannelWithOffer(Offer offer, byte[] measuredRoot, byte[] decodePolicyHash,
                                              byte[] agentKey, BigInteger escrow, byte[] agentSignature) {
        ScaleWriter w = new ScaleWriter().u8(CC).u8(offer.feeProfile != null ? CC_OPEN_WITH_PROFILED_OFFER : CC_OPEN_WITH_OFFER);
        writeOffer(w, offer);
        w.hash256(measuredRoot).hash256(decodePolicyHash).hash256(agentKey)
                .u128(escrow).bytes(agentSignature).u8(0); // settlementClass Standard
        if (offer.feeProfile != null) w.u8(offer.feeProfile);
        return w.toBytes();
    }

    private static void writeOffer(ScaleWriter w, Offer o) {
        w.hash256(o.miner).hash256(o.modelHash).u8(o.precision).hash256(o.enclaveKey)
                .u128(o.minEscrow)
                .u32(o.maxTurns).u32(o.maxDuration).u32(o.reattestEvery)
                .u32(o.capacityHint).u32(o.expiry).u64(o.nonce)
                .optionNone(); // forward terms: spot offers only
    }

    public static byte[] timeout(byte[] channelId) {
        return new ScaleWriter().u8(CC).u8(CC_TIMEOUT).hash256(channelId).toBytes();
    }

    public static byte[] expireForceOpen(byte[] channelId) {
        return new ScaleWriter().u8(CC).u8(CC_EXPIRE_FORCE_OPEN).hash256(channelId).toBytes();
    }

    public static byte[] finalize(byte[] channelId) {
        return new ScaleWriter().u8(CC).u8(CC_FINALIZE).hash256(channelId).toBytes();
    }

    /** VerifiedTurn record for settle / forceSettle. */
    public static class VerifiedTurn {
        public int leafVersion;         // 0..3
        public long turnIndex;
        public byte[] hIn, hOut;
        public BigInteger gN = BigInteger.ZERO;
        public byte[] decodePolicyHash; // zero32 for V0/V1
        public byte[] hIds;             // zero32 unless V3
        public byte[] toplocCommitmentHash; // zero32 unless V3
        public BigInteger minerRecvMs = BigInteger.ZERO, minerDoneMs = BigInteger.ZERO, latencyMs = BigInteger.ZERO;
        public byte[] enclaveSig;        // 64
        public List<MerkleNode> merklePath;
    }

    public static class MerkleNode {
        public byte[] sibling;
        public boolean siblingIsLeft;

        public MerkleNode(byte[] s, boolean left) { sibling = s; siblingIsLeft = left; }
    }

    public static class DataRef {
        public byte[] commitment;
        public int providerId;
        public int retention; // 0 Ephemeral, 1 Leased
    }

    public static byte[] settlement(boolean force, byte[] channelId, byte[] finalRoot, BigInteger aggregateGn,
                                    byte[] claimedMeasuredRoot, byte[] agentReceiptSig, DataRef transcriptRef,
                                    List<VerifiedTurn> turns) {
        ScaleWriter w = new ScaleWriter().u8(CC).u8(force ? CC_FORCE_SETTLE : CC_SETTLE)
                .hash256(channelId).hash256(finalRoot).u128(aggregateGn)
                .hash256(claimedMeasuredRoot).bytes(agentReceiptSig);
        if (transcriptRef == null) w.optionNone();
        else w.optionSome().hash256(transcriptRef.commitment).u8(transcriptRef.providerId).u8(transcriptRef.retention);
        w.vecLen(turns.size());
        for (VerifiedTurn t : turns) {
            w.u8(t.leafVersion).u32(t.turnIndex)
                    .hash256(t.hIn).hash256(t.hOut).u128(t.gN)
                    .hash256(t.decodePolicyHash == null ? new byte[32] : t.decodePolicyHash)
                    .hash256(t.hIds == null ? new byte[32] : t.hIds)
                    .hash256(t.toplocCommitmentHash == null ? new byte[32] : t.toplocCommitmentHash)
                    .u64(t.minerRecvMs).u64(t.minerDoneMs).u64(t.latencyMs)
                    .bytes(t.enclaveSig);
            if (t.merklePath == null) w.vecLen(0);
            else {
                w.vecLen(t.merklePath.size());
                for (MerkleNode n : t.merklePath) w.hash256(n.sibling).bool(n.siblingIsLeft);
            }
        }
        return w.toBytes();
    }

    public static byte[] batchAll(List<byte[]> calls) {
        ScaleWriter w = new ScaleWriter().u8(UTILITY).u8(UTILITY_BATCH_ALL).vecLen(calls.size());
        for (byte[] c : calls) w.bytes(c);
        return w.toBytes();
    }

    public static byte[] transferKeepAlive(byte[] destPub32, BigInteger amount) {
        return new ScaleWriter().u8(BALANCES).u8(BALANCES_TRANSFER_KEEP_ALIVE)
                .u8(0).hash256(destPub32)  // MultiAddress::Id
                .compact(amount)
                .toBytes();
    }

    public static String hex0x(byte[] call) { return Hex.toHex0x(call); }
}
