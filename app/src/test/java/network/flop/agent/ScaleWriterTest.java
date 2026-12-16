package network.flop.agent;

import network.flop.agent.scale.ScaleReader;
import network.flop.agent.scale.ScaleWriter;

import java.math.BigInteger;

/** SCALE writer/reader round-trip sanity on a synthetic System::Events blob (ChannelOpened pattern). */
public final class ScaleWriterTest {
    private ScaleWriterTest() {}

    static void wEvents() {
        byte[] channelId = new byte[32];
        for (int i = 0; i < 32; i++) channelId[i] = (byte) i;
        byte[] miner = new byte[32];
        for (int i = 0; i < 32; i++) miner[i] = (byte) (0xA0 + i);
        // phase (ApplyExtrinsic) + compact count 1 + ChannelOpened(id, miner, escrow)
        ScaleWriter w = new ScaleWriter();
        w.u8(0).compact(java.math.BigInteger.ONE); // phase + compact event count 1
        w.bytes(channelId).bytes(miner).u128(BigInteger.valueOf(3500000000000000000L));
        byte[] blob = w.toBytes();

        ScaleReader r = new ScaleReader(blob);
        if (r.u8() != 0) throw new AssertionError("phase mismatch");
        if (r.compact().intValue() != 1) throw new AssertionError("event count mismatch");
        byte[] idBack = new byte[32];
        for (int i = 0; i < 32; i++) idBack[i] = (byte) r.u8();
        byte[] minerBack = new byte[32];
        for (int i = 0; i < 32; i++) minerBack[i] = (byte) r.u8();
        if (!java.util.Arrays.equals(idBack, channelId) || !java.util.Arrays.equals(minerBack, miner))
            throw new AssertionError("ChannelOpened round-trip failed");
        if (r.u128().longValue() != 3500000000000000000L) throw new AssertionError("escrow mismatch");
    }
}
