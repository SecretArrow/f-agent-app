package network.flop.agent.chain;

import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.SS58;
import network.flop.agent.scale.ScaleReader;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * SCALE decoders for the FLOP testnet runtime structures the agent reads
 * (layouts pinned from live metadata, spec 1014049).
 */
public final class ChainTypes {
    private ChainTypes() {}

    public static final int PALLET_COMPUTE_CHANNEL = 103;
    public static final int PALLET_SYSTEM = 0;
    public static final int PALLET_BALANCES = 4;

    // ---- system.account ----
    public static class AccountInfo {
        public long nonce;
        public BigInteger free = BigInteger.ZERO, reserved = BigInteger.ZERO, frozen = BigInteger.ZERO;
        public BigInteger total() { return free.add(reserved); }
    }

    public static AccountInfo decodeAccount(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        AccountInfo a = new AccountInfo();
        a.nonce = r.u32();
        r.u32(); r.u32(); r.u32(); // consumers, providers, sufficients
        a.free = r.u128();
        a.reserved = r.u128();
        a.frozen = r.u128();
        return a;
    }

    // ---- computeChannel.channels ----
    public static class Channel {
        public byte[] agent, miner, modelHash, measuredRoot, enclaveKey, agentKey;
        public int precision;
        public BigInteger escrow = BigInteger.ZERO;
        public int maxTurns, maxDuration, reattestEvery;
        public BigInteger nonce = BigInteger.ZERO;
        public long openedAt, lastAttestedAt;
        public String state; // open | settling | closed | pendingAck
        public Settling settling;
        public long ackDeadline;       // pendingAck
        public BigInteger lockedComputeConsumed = BigInteger.ZERO;
        public byte[] decodePolicyHash; // from ChannelDecodePolicies
        public BigInteger pricePerGn = BigInteger.ONE; // resolved (1 legacy)

        public String minerSs58() { return SS58.encode(miner); }
        public String agentSs58() { return SS58.encode(agent); }
        public double escrowFlop() { return rawToFlop(escrow); }
    }

    public static class Settling {
        public byte[] finalRoot;
        public BigInteger claimedGn = BigInteger.ZERO;
        public long challengeEnd;
    }

    /** Option<Channel>: returns null when None (channel gone). */
    public static Channel decodeChannel(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return null;
        Channel c = new Channel();
        c.agent = r.hash256();
        c.miner = r.hash256();
        c.modelHash = r.hash256();
        c.measuredRoot = r.hash256();
        c.precision = r.u8();
        c.enclaveKey = r.hash256();
        c.agentKey = r.hash256();
        c.escrow = r.u128();
        c.maxTurns = (int) r.u32();
        c.maxDuration = (int) r.u32();
        c.reattestEvery = (int) r.u32();
        c.nonce = r.u64();
        c.openedAt = r.u32();
        c.lastAttestedAt = r.u32();
        int stateIdx = r.u8();
        if (stateIdx == 0) {
            c.state = "open";
        } else if (stateIdx == 1) {
            c.state = "settling";
            c.settling = new Settling();
            c.settling.finalRoot = r.hash256();
            c.settling.claimedGn = r.u128();
            c.settling.challengeEnd = r.u32();
        } else if (stateIdx == 2) {
            c.state = "closed";
        } else if (stateIdx == 3) {
            c.state = "pendingAck";
            c.ackDeadline = r.u32();
        } else {
            throw new IllegalArgumentException("unknown channel state " + stateIdx);
        }
        // transcript_ref: Option<{commitment32, provider_id u8, retention enum}>
        if (r.optionSome()) { r.hash256(); r.u8(); r.u8(); }
        // weights_pin: Option<H256>
        if (r.optionSome()) r.hash256();
        c.lockedComputeConsumed = r.u128();
        return c;
    }

    /** ChannelDecodePolicies storage: Option<H256>. */
    public static byte[] decodeChannelPolicy(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return null;
        return r.hash256();
    }

    /** ChannelPricePerGn: Option<u128>. */
    public static BigInteger decodePrice(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return BigInteger.ONE;
        return r.u128();
    }

    /** ChannelAuthoredOpenedAt: Option<u32>. */
    public static Long decodeAuthoredAt(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return null;
        return r.u32();
    }

    // ---- hwCalibration.benchmarkBurstCaps ----
    public static class BurstCap {
        public BigInteger capGflopsPerSec = BigInteger.ZERO;
        public long acceptedAt;
    }

    /** Option<{cap_gflops u64, empirical u64, tier enum, version u32, accepted_at u32, verified u32, elapsed u64, expected u128}> */
    public static BurstCap decodeBurstCap(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return null;
        BurstCap b = new BurstCap();
        b.capGflopsPerSec = r.u64();
        r.u64(); // empirical
        r.u8();  // assurance tier
        r.u32(); // calibration version
        b.acceptedAt = r.u32();
        r.u32(); // verified jobs
        r.u64(); // burst elapsed blocks
        r.u128(); // expected gn sum
        return b;
    }

    // ---- modelRegistry.models ----
    public static class ModelEntry {
        public byte[] modelHash;
        public String name, version;
        public boolean verified;
        public List<Integer> precisions = new ArrayList<>();
    }

    public static ModelEntry decodeModel(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return null;
        ModelEntry m = new ModelEntry();
        m.modelHash = r.hash256();
        m.name = text(r);
        m.version = text(r);
        r.hash256(); // publisher
        r.u64(); // published_at
        byteVec(r); // model_uri
        r.hash256(); // license
        int arch = r.u8();
        if (arch == 5) byteVec(r); // Custom(Vec<u8>)
        r.u32(); // params_billion
        int pc = r.vecLen();
        for (int i = 0; i < pc; i++) m.precisions.add(r.u8());
        r.u64(); // gflops_per_token
        r.u32(); // min_vram
        int status = r.u8();
        m.verified = status == 1;
        // approved_by: Vec<AccountId>
        skipVecItems(r, r.vecLen(), 32);
        // supported_tee_platforms: Vec<enum>
        int tc = r.vecLen();
        for (int i = 0; i < tc; i++) r.u8();
        // benchmark_scores: Vec<{name Vec<u8>, score u32, verified_at u64, verified_by H256, decays u64, source enum}>
        int bs = r.vecLen();
        for (int i = 0; i < bs; i++) { byteVec(r); r.u32(); r.u64(); r.hash256(); r.u64(); r.u8(); }
        // registered_miners: Vec<{miner32, gpu Vec<u8>, vram u32, tee u8, availability u8, last_active u64, tasks u64, avg_lat u64, success Option<u32>}>
        int rm = r.vecLen();
        for (int i = 0; i < rm; i++) {
            r.hash256(); byteVec(r); r.u32(); r.u8(); r.u8(); r.u64(); r.u64(); r.u64();
            if (r.optionSome()) r.u32();
        }
        r.u32(); // online_miner_count
        r.u128(); // avg price
        r.u64(); r.u64(); // avg lat, p99
        if (r.optionSome()) r.u32(); // task success rate
        r.u64(); r.u64(); // totals
        // task_types: Vec<enum>
        int tt = r.vecLen();
        for (int i = 0; i < tt; i++) r.u8();
        return m;
    }

    /** AllowedDecodePolicies: Option<Vec<H256>>. */
    public static List<byte[]> decodePolicies(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        List<byte[]> out = new ArrayList<>();
        if (!r.optionSome()) return out;
        int n = r.vecLen();
        for (int i = 0; i < n; i++) out.add(r.hash256());
        return out;
    }

    /** MeasuredRoots: Option<H256>. */
    public static byte[] decodeMeasuredRoot(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        if (!r.optionSome()) return null;
        return r.hash256();
    }

    /** UsedOfferNonces: Option<H256> (any value = used). */
    public static boolean decodeOptionPresence(byte[] storage) {
        if (storage == null || storage.length == 0) return false;
        return new ScaleReader(storage).optionSome();
    }

    // ---- assets (Agent Vouchers) ----
    public static class AssetBalance {
        public BigInteger balance = BigInteger.ZERO;
        public String status;
    }

    public static AssetBalance decodeAssetAccount(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        AssetBalance a = new AssetBalance();
        if (!r.optionSome()) return a;
        a.balance = r.u128();
        a.status = r.u8() == 0 ? "liquid" : "frozen";
        // reason + extra (unit)
        return a;
    }

    public static class AssetMeta {
        public String name, symbol;
        public int decimals;
    }

    public static AssetMeta decodeAssetMeta(byte[] storage) {
        ScaleReader r = new ScaleReader(storage);
        AssetMeta m = new AssetMeta();
        if (!r.optionSome()) return null;
        r.u128(); // deposit
        m.name = text(r);
        m.symbol = text(r);
        m.decimals = r.u8();
        return m;
    }

    // ---- validators.inferenceFeeStatus ----
    /** 0 Uninitialized | 1 Initializing | 2 Ready | 3 Faulted; Ready → offers carry feeProfile 1. */
    public static Integer decodeInferenceFeeStatus(byte[] storage) {
        if (storage == null || storage.length < 1) return null;
        return storage[0] & 0xFF;
    }

    // ---- events ----
    /**
     * Scan the raw System::Events SCALE blob for computeChannel records (pallet 103).
     *
     * Each event record is {phase, Event{pallet u8, event u8, fields…}, topics}. A full
     * metadata-driven decode is overkill here: we search for the two-byte prefix
     * [0x67, eventIndex] and parse the known field layout forward. Callers verify any
     * candidate against on-chain channel state, so a stray byte match cannot be
     * mistaken for a real event (mirrors how flop-loop re-checks found channels).
     */
    public static List<CcEvent> scanCcEvents(byte[] eventsBlob, int... wantedIndexes) {
        List<CcEvent> out = new ArrayList<>();
        if (eventsBlob == null) return out;
        boolean[] want = new boolean[256];
        boolean any = false;
        for (int i : wantedIndexes) { want[i & 0xFF] = true; any = true; }
        for (int pos = 0; pos + 2 <= eventsBlob.length; pos++) {
            if ((eventsBlob[pos] & 0xFF) != 103) continue;
            int idx = eventsBlob[pos + 1] & 0xFF;
            if (!(!any || want[idx])) continue;
            try {
                byte[] rest = java.util.Arrays.copyOfRange(eventsBlob, pos + 2, eventsBlob.length);
                CcEvent e = parseCc(idx, rest);
                e.dataOffset = pos;
                out.add(e);
            } catch (Exception ignore) {
                // not a real event start (mid-field byte match) — skip
            }
        }
        return out;
    }

    /** Known computeChannel events (pallet 103); index list from live metadata. */
    public static class CcEvent {
        public int index;
        public int dataOffset;        // byte offset in the events blob
        public byte[] channelId;
        public byte[] who1;         // agent or miner
        public byte[] who2;         // miner
        public BigInteger amount1;  // escrow / refunded / minerPaid
        public byte[] hash1;        // measuredRoot / finalRoot
        public long u32a;           // ackDeadline / challengeEnd / failedAcks
        public BigInteger aggregateGn;
        public boolean cooperative;
        public String name;
    }

    /** Parse the raw data fields of a computeChannel event by its index. */
    public static CcEvent parseCc(int eventIndex, byte[] data) {
        ScaleReader r = new ScaleReader(data);
        CcEvent e = new CcEvent();
        e.index = eventIndex;
        switch (eventIndex) {
            case 0: e.name = "ChannelOpened"; e.channelId = r.hash256(); e.who1 = r.hash256(); e.who2 = r.hash256(); e.amount1 = r.u128(); e.hash1 = r.hash256(); break;
            case 20: e.name = "ForceOpenRequested"; e.channelId = r.hash256(); e.who1 = r.hash256(); e.who2 = r.hash256(); e.amount1 = r.u128(); e.u32a = r.u32(); break;
            case 21: e.name = "ForceOpenExpired"; e.channelId = r.hash256(); e.who2 = r.hash256(); e.amount1 = r.u128(); e.u32a = r.u32(); break;
            case 22: e.name = "EscrowToppedUp"; e.name = "EscrowToppedUp"; e.channelId = r.hash256(); e.amount1 = r.u128(); break;
            case 23: e.name = "Settled"; e.channelId = r.hash256(); e.amount1 = r.u128(); r.u128(); e.aggregateGn = r.u128(); e.cooperative = r.bool(); break;
            case 24: e.name = "SettlementPosted"; e.channelId = r.hash256(); e.hash1 = r.hash256(); e.aggregateGn = r.u128(); e.u32a = r.u32(); break;
            case 25: e.name = "TimedOutRefunded"; e.channelId = r.hash256(); e.amount1 = r.u128(); break;
            case 47: e.name = "AuditDataForfeited"; e.channelId = r.hash256(); r.hash256(); r.u128(); r.u128(); break;
            default: e.name = "cc/" + eventIndex; e.channelId = data.length >= 32 ? java.util.Arrays.copyOf(data, 32) : data; break;
        }
        return e;
    }

    // ---- helpers ----
    static String text(ScaleReader r) { return new String(byteVec(r), StandardCharsets.UTF_8); }

    static byte[] byteVec(ScaleReader r) { int n = r.vecLen(); return r.bytes(n); }

    static void skipVecItems(ScaleReader r, int n, int itemSize) { r.bytes(n * itemSize); }

    public static double rawToFlop(BigInteger raw) {
        return raw.doubleValue() / 1e18;
    }

    public static BigInteger flopToRaw(double flop) {
        return BigInteger.valueOf(Math.round(flop * 1e18));
    }

    public static String flopStr(double f) {
        return f >= 100 ? String.format("%.0f", f) : f >= 10 ? String.format("%.1f", f) : String.format("%.3f", f);
    }

    public static String hex0x(byte[] b) { return Hex.toHex0x(b); }
}
