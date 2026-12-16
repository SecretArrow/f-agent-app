package network.flop.agent;

import network.flop.agent.crypto.SS58;

/** Alice's canonical sr25519 address (ss58 format 42) — the account used by the storage-key vectors. */
public final class SS58Test {
    private SS58Test() {}

    public static byte[] decodeAlice() {
        return SS58.decode("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY");
    }
}
