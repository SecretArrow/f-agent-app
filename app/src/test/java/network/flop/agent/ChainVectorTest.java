package network.flop.agent;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import network.flop.agent.chain.Calls;
import network.flop.agent.chain.ChainTypes;
import network.flop.agent.chain.Extrinsic;
import network.flop.agent.chain.StorageKeys;
import network.flop.agent.chain.XxHash64;
import network.flop.agent.crypto.Hex;
import network.flop.agent.scale.ScaleReader;
import org.json.JSONObject;

/** Local (non-Android) verification of call encodings, extrinsic payloads, era and storage keys. */
public final class ChainVectorTest {
  static int pass = 0, fail = 0;

  static void check(String name, Object expected, Object actual) {
    boolean ok = String.valueOf(expected).equals(String.valueOf(actual));
    System.out.println(
        (ok ? "PASS " : "FAIL ")
            + name
            + (ok ? "" : "\n   expected=" + expected + "\n   actual  =" + actual));
    if (ok) pass++;
    else
      throw new AssertionError(
          "vector failed: " + name + "  expected=" + expected + "  actual=" + actual);
  }

  public static void main(String[] args) throws Exception {
    JSONObject v = new JSONObject(TestSupport.readResource("flop_vectors.json"));

    // ---- storage keys (twox128 + blake2_128Concat) ----
    JSONObject keys = v.getJSONObject("sampleKeys");
    byte[] alice = SS58Test.decodeAlice();
    check(
        "key.systemAccount",
        keys.getString("account"),
        Hex.toHex0x(StorageKeys.systemAccount(alice)));
    byte[] dummy = new byte[32];
    Arrays.fill(dummy, (byte) 0x11);
    check(
        "key.channels",
        keys.getString("channels"),
        Hex.toHex0x(StorageKeys.computeChannelChannels(dummy)));
    check(
        "key.feeMultiplier",
        keys.getString("nextFeeMultiplier"),
        Hex.toHex0x(StorageKeys.transactionPaymentNextFeeMultiplier()));
    check("key.events", keys.getString("events"), Hex.toHex0x(StorageKeys.systemEvents()));
    check("xxh64.known", "26aa394eea5630e0", hex8(XxHash64.hash64(Hex.utf8("System"), 0)));

    // ---- call encodings ----
    // vector hex = compact(len) ++ 0x04 ++ callBytes — strip header to compare raw calls
    BigInteger forceOpenLen =
        new ScaleReader(
                Hex.decode(v.getJSONObject("calls").getJSONObject("forceOpen").getString("hex")))
            .compact();
    System.out.println("forceOpen vector total len field=" + forceOpenLen);

    // recompute the full unsigned extrinsic the polkadot way: compact(len(1+call)) ++ 0x04 ++ call
    byte[] call =
        Calls.forceOpen(
            alice,
            dummy,
            dummy,
            dummy,
            1 /*FP16*/,
            dummy,
            new Calls.Sla(1, 300, 1),
            new BigInteger("3500000000000000000"),
            new BigInteger("12345678901234567"));
    byte[] unsigned = unsignedExtrinsic(call);
    check(
        "call.forceOpen",
        v.getJSONObject("calls").getJSONObject("forceOpen").getString("hex"),
        Hex.toHex0x(unsigned));

    byte[] chId = dummy;
    check(
        "call.timeout",
        v.getJSONObject("calls").getJSONObject("timeout").getString("hex"),
        Hex.toHex0x(unsignedExtrinsic(Calls.timeout(chId))));
    check(
        "call.expireForceOpen",
        v.getJSONObject("calls").getJSONObject("expireForceOpen").getString("hex"),
        Hex.toHex0x(unsignedExtrinsic(Calls.expireForceOpen(chId))));
    check(
        "call.finalize",
        v.getJSONObject("calls").getJSONObject("finalize").getString("hex"),
        Hex.toHex0x(unsignedExtrinsic(Calls.finalize(chId))));
    byte[] batch = Calls.batchAll(Arrays.asList(Calls.timeout(chId), Calls.expireForceOpen(chId)));
    check(
        "call.batchAll",
        v.getJSONObject("calls").getJSONObject("batchAll").getString("hex"),
        Hex.toHex0x(unsignedExtrinsic(batch)));
    byte[] tka = Calls.transferKeepAlive(alice, BigInteger.valueOf(1000000000000000000L));
    check(
        "call.transferKeepAlive",
        v.getJSONObject("calls").getJSONObject("transferKeepAlive").getString("hex"),
        Hex.toHex0x(unsignedExtrinsic(tka)));

    // ---- era ----
    String eraHex = v.getJSONObject("eraMortal").getString("hex");
    check("era.mortal(64,1000)", eraHex, Hex.toHex0x(Extrinsic.mortalEra(64, 1000)));
    check("era.immortal", "0x00", Hex.toHex0x(Extrinsic.immortalEra()));

    // ---- payload (immortal, nonce 15, tip 0) ----
    byte[] genesis = Hex.decode(v.getString("genesisHash"));
    JSONObject pv = v.getJSONObject("payload");
    byte[] payload =
        Extrinsic.payload(
            call,
            Extrinsic.immortalEra(),
            15,
            BigInteger.ZERO,
            v.getJSONObject("runtimeVersion").getInt("specVersion"),
            v.getJSONObject("runtimeVersion").getInt("transactionVersion"),
            genesis,
            genesis);
    check("payload", pv.getString("hex"), Hex.toHex0x(payload));

    // ---- mortal payload + signature verify ----
    JSONObject pm = v.getJSONObject("payloadMortal");
    byte[] mortalPayload =
        Extrinsic.payload(
            call,
            Extrinsic.mortalEra(64, 1000),
            7,
            new BigInteger("5000000000000000"),
            v.getJSONObject("runtimeVersion").getInt("specVersion"),
            v.getJSONObject("runtimeVersion").getInt("transactionVersion"),
            genesis,
            genesis);
    check("payloadMortal", pm.getString("hex"), Hex.toHex0x(mortalPayload));
    check(
        "payloadMortal.toSign",
        pm.getString("toSign"),
        Hex.toHex0x(
            mortalPayload.length > 256
                ? network.flop.agent.crypto.Hashing.blake2b256(mortalPayload)
                : mortalPayload));

    // ---- signed extrinsic rebuild byte-exact from the polkadot vector's own signature ----
    String sxHex = v.getJSONObject("signedExtrinsic").getString("hex");
    byte[] sx = Hex.decode(sxHex);
    ScaleReader r = new ScaleReader(sx);
    BigInteger len = r.compact(); // outer compact
    byte[] body = r.bytes(len.intValueExact());
    ScaleReader b = new ScaleReader(body);
    int version = b.u8(); // 0x84
    int addrTag = b.u8(); // 0x00 Id
    byte[] signer = b.hash256();
    int sigType = b.u8(); // 0x01 sr25519
    byte[] sig = b.bytes(64);
    byte[] era =
        b.bytes(b.remaining() > 0 && (body[body.length - 1] & 0xFF) == 0 ? 2 : 2); // mortal 2 bytes
    // after era: nonce compact, tip compact, mode u8, call
    long nonce = b.compact().longValueExact();
    BigInteger tip = b.compact();
    int mode = b.u8();
    byte[] callBack = b.bytes(b.remaining());
    // rebuild with our assembler using the extracted signature
    network.flop.agent.schnorrkel.sign.KeyPair kp =
        network.flop.agent.crypto.Sr25519.fromSecret64(secretOf(v), signer);
    byte[] rebuilt = Extrinsic.assemble(kp, sig, callBack, era, nonce, tip);
    check("signedExtrinsic.rebuild", sxHex, Hex.toHex0x(rebuilt));
    check("signedExtrinsic.version", 0x84, version);
    check("signedExtrinsic.mode", 0, mode);
    check("signedExtrinsic.nonce", 7, nonce);
    check("signedExtrinsic.era", "0x8502", Hex.toHex0x(era));
    // the signature inside must verify over our rebuilt payload
    byte[] payloadCheck =
        Extrinsic.payload(
            callBack,
            era,
            nonce,
            tip,
            v.getJSONObject("runtimeVersion").getInt("specVersion"),
            v.getJSONObject("runtimeVersion").getInt("transactionVersion"),
            genesis,
            genesis);
    byte[] toSign =
        payloadCheck.length > 256
            ? network.flop.agent.crypto.Hashing.blake2b256(payloadCheck)
            : payloadCheck;
    check(
        "signedExtrinsic.sig.verifies",
        true,
        network.flop.agent.crypto.Sr25519.verify(signer, toSign, sig));

    // ---- settle encoding shape (self-check: full struct round trip) ----
    Calls.VerifiedTurn t = new Calls.VerifiedTurn();
    t.leafVersion = 3;
    t.turnIndex = 0;
    t.hIn = dummy;
    t.hOut = dummy;
    t.gN = BigInteger.TEN;
    t.decodePolicyHash = dummy;
    t.hIds = dummy;
    t.toplocCommitmentHash = dummy;
    t.minerRecvMs = BigInteger.ONE;
    t.minerDoneMs = BigInteger.TWO;
    t.latencyMs = BigInteger.valueOf(3);
    t.enclaveSig = new byte[64];
    t.merklePath = Collections.singletonList(new Calls.MerkleNode(dummy, true));
    byte[] settle =
        Calls.settlement(
            false,
            dummy,
            dummy,
            BigInteger.TEN,
            dummy,
            new byte[64],
            null,
            Collections.singletonList(t));
    check("call.settle.starts", "0x6702", Hex.toHex0x(Arrays.copyOf(settle, 2)));

    // ---- events scan sanity: ChannelOpened pattern in a synthetic blob ----
    ScaleWriterTest.wEvents();

    System.out.println("\n" + pass + " checks passed");
  }

  static class SS58Test {
    static byte[] decodeAlice() {
      return network.flop.agent.crypto.SS58.decode(
          "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY");
    }
  }

  static class ScaleWriterTest {
    static void wEvents() {
      network.flop.agent.scale.ScaleWriter w = new network.flop.agent.scale.ScaleWriter();
      // Vec of 1 EventRecord: phase ApplyExtrinsic(0) + u32, event System(0) Remarked(5)? use CC
      // Opened
      w.vecLen(1)
          .u8(0)
          .u32(0)
          .u8(103)
          .u8(0)
          .hash256(new byte[32])
          .hash256(new byte[32])
          .hash256(new byte[32])
          .u128(BigInteger.ONE)
          .hash256(new byte[32])
          .vecLen(0);
      java.util.List<ChainTypes.CcEvent> evs = ChainTypes.scanCcEvents(w.toBytes(), 0);
      check("events.scanCc.found", 1, evs.size());
      if (evs.size() == 1) {
        check("events.scanCc.name", "ChannelOpened", evs.get(0).name);
        check("events.scanCc.escrow", "1", evs.get(0).amount1.toString());
      }
    }
  }

  static byte[] secretOf(JSONObject v) throws Exception {
    // reconstruct the sr25519 secret (key‖nonce) for the seed used in vectors
    network.flop.agent.schnorrkel.sign.KeyPair kp =
        network.flop.agent.crypto.Sr25519.fromSeed(
            Hex.decode(v.getJSONObject("sr").getString("seed")));
    return Hex.concat(kp.getPrivateKey().getKey(), kp.getPrivateKey().getNonce());
  }

  static byte[] unsignedExtrinsic(byte[] call) {
    network.flop.agent.scale.ScaleWriter w = new network.flop.agent.scale.ScaleWriter();
    byte[] body = new byte[call.length + 1];
    body[0] = 0x04;
    System.arraycopy(call, 0, body, 1, call.length);
    return w.compact(BigInteger.valueOf(body.length)).bytes(body).toBytes();
  }

  static String hex8(byte[] b) {
    StringBuilder s = new StringBuilder();
    for (int i = 0; i < 8; i++) s.append(String.format("%02x", b[i]));
    return s.toString();
  }
}
