package network.flop.agent;

import org.junit.Test;

/**
 * Runs the two polkadot ground-truth harnesses inside CI so the sr25519
 * crypto, ss58/keystore codecs and SCALE/extrinsic encodings stay verified.
 */
public final class HarnessJunitTest {
    @Test
    public void polkadotCryptoVectors() throws Exception {
        VectorTest.main(new String[0]);
    }

    @Test
    public void chainEncodeVectors() throws Exception {
        ChainVectorTest.main(new String[0]);
    }
}
