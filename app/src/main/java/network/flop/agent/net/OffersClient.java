package network.flop.agent.net;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import network.flop.agent.chain.ChainApi;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.SS58;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.sign.KeyPair;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Miner discovery and signed-offer listing: FLOPMesh public feed
 * (https://flopmesh.com/api/session-offers), the official signed-offer indexer
 * (mailbox.testnet.flop.network) and the public settle tracker (flop.trackingport.com/api/miners).
 */
public final class OffersClient {
  public static final String DEFAULT_MESH_URL = "https://flopmesh.com/api/session-offers";
  public static final String DEFAULT_INDEXER = "https://mailbox.testnet.flop.network";
  public static final String DEFAULT_TRACKER_URL = "https://flop.trackingport.com/api/miners";
  public static final long INDEXED_INFERENCE_FEE_PROFILE = 1;

  /** Spot session offer as published by miners (mirrors pallet StandingOffer). */
  public static class Offer {
    public byte[] miner, modelHash, enclaveKey;
    public int precision;
    public BigInteger minEscrow = BigInteger.ZERO;
    public long maxTurns, maxDuration, reattestEvery, capacityHint, expiry;
    public BigInteger nonce = BigInteger.ZERO;
    public byte[] minerSignature;
    public Integer feeProfile;
    public boolean forward;

    /** endpoint + model_slug come from the feed (not signed). */
    public String endpoint, model;

    public int freeSlots = 1;
    public boolean capacityFits = true, routable = true;
  }

  public static class TrackerEntry {
    public byte[] miner;
    public String endpoint;
    public List<String> models = new ArrayList<>();
    public long settled1h, opened24h;
    public double rate24h = Double.NaN;
  }

  private OffersClient() {}

  // ---- FLOPMesh feed ----

  public static CompletableFuture<List<Offer>> meshOffers(String url) {
    return Http.get(url == null ? DEFAULT_MESH_URL : url)
        .thenApply(
            r -> {
              if (!r.ok()) throw new IllegalStateException("offer feed HTTP " + r.code);
              JSONObject j = Http.parseJson(r.body);
              JSONArray list = j.optJSONArray("data");
              if (list == null) list = j.optJSONArray("offers");
              List<Offer> out = new ArrayList<>();
              if (list == null) return out;
              for (int i = 0; i < list.length(); i++) {
                try {
                  JSONObject o = list.getJSONObject(i);
                  JSONObject raw = o.getJSONObject("offer");
                  Offer of = new Offer();
                  of.miner = SS58.decode(raw.getString("miner"));
                  of.modelHash = Hex.decode(raw.getString("modelHash"));
                  of.enclaveKey = Hex.decode(raw.getString("enclaveKey"));
                  of.precision = raw.getInt("precision");
                  of.minEscrow = unsigned(raw.get("minEscrow"));
                  of.maxTurns = raw.getLong("maxTurns");
                  of.maxDuration = unsigned(raw.get("maxDuration")).longValue();
                  of.reattestEvery = raw.getLong("reattestEvery");
                  of.capacityHint = raw.getLong("capacityHint");
                  of.expiry = unsigned(raw.get("expiry")).longValue();
                  of.nonce = unsigned(raw.get("nonce"));
                  of.minerSignature = Hex.decode(o.getString("minerSignature"));
                  of.feeProfile = raw.has("feeProfile") ? (Integer) raw.get("feeProfile") : null;
                  of.forward = raw.has("forward") && !raw.isNull("forward");
                  of.endpoint = o.optString("endpoint", null);
                  of.model = o.optString("model_slug", o.optString("model", null));
                  of.freeSlots = o.optInt("capacity_free_slots", 1);
                  of.capacityFits = !o.has("capacity_fits") || o.optBoolean("capacity_fits", true);
                  of.routable = !o.has("routable") || o.optBoolean("routable", true);
                  out.add(of);
                } catch (Exception ignore) {
                }
              }
              return out;
            });
  }

  private static BigInteger unsigned(Object v) {
    if (v instanceof Number) return BigInteger.valueOf(((Number) v).longValue());
    return new BigInteger(String.valueOf(v).trim());
  }

  // ---- signed-offer message (flop-session-offer-v1/v4), verified exactly like the SDK ----

  private static final byte[] SPOT_OFFER_TAG = Hex.utf8("flop-session-offer-v1");
  private static final byte[] PROFILED_OFFER_TAG = Hex.utf8("flop-session-offer-v4");

  /** Exact signed preimage for a spot (v1) or profiled (v4) offer. */
  public static byte[] offerPreimage(byte[] genesisHash, Offer o) {
    byte[] spot =
        Hex.concat(
            o.miner,
            o.modelHash,
            new byte[] {(byte) o.precision},
            o.enclaveKey,
            leU128(o.minEscrow),
            leU32(o.maxTurns),
            leU32(o.maxDuration),
            leU32(o.reattestEvery),
            leU32(o.capacityHint),
            leU32(o.expiry),
            leU64(o.nonce));
    if (o.feeProfile == null) {
      return Hex.concat(SPOT_OFFER_TAG, fixed(genesisHash, 32), spot);
    }
    return Hex.concat(
        PROFILED_OFFER_TAG,
        fixed(genesisHash, 32),
        new byte[] {(byte) (int) (long) o.feeProfile},
        spot);
  }

  private static byte[] fixed(byte[] b, int len) {
    if (b == null || b.length != len)
      throw new IllegalArgumentException("expected " + len + " bytes");
    return b;
  }

  static byte[] leU32(long v) {
    byte[] b = new byte[4];
    for (int i = 0; i < 4; i++) b[i] = (byte) (v >>> (8 * i));
    return b;
  }

  static byte[] leU64(BigInteger v) {
    byte[] b = new byte[8];
    for (int i = 0; i < 8; i++)
      b[i] = v.shiftRight(8 * i).and(BigInteger.valueOf(0xFF)).byteValue();
    return b;
  }

  static byte[] leU128(BigInteger v) {
    byte[] b = new byte[16];
    for (int i = 0; i < 16; i++)
      b[i] = v.shiftRight(8 * i).and(BigInteger.valueOf(0xFF)).byteValue();
    return b;
  }

  /** Verify a miner-signed offer against its miner key. */
  public static boolean verifyOffer(byte[] genesisHash, Offer o) {
    if (o.forward) return false; // only spot offers are used
    return Sr25519.verify(o.miner, offerPreimage(genesisHash, o), o.minerSignature);
  }

  // ---- acceptance signature (agent side, what open_channel_with_offer carries) ----

  private static final byte[] SPOT_ACCEPT_TAG = Hex.utf8("flop-session-offer-accept-v1");
  private static final byte[] PROFILED_ACCEPT_TAG = Hex.utf8("flop-session-offer-accept-v4");

  /**
   * Sign the agent acceptance of a spot offer: accept-v1 = "flop-session-offer-accept-v1" ‖ genesis
   * ‖ agent ‖ [feeProfile u8] ‖ offer ‖ measuredRoot ‖ decodePolicyHash ‖ agentKey ‖ escrow(u128) ‖
   * settlementClass(u8)
   */
  public static byte[] signOfferAcceptance(
      KeyPair agentKey,
      byte[] genesisHash,
      Offer o,
      byte[] measuredRoot,
      byte[] decodePolicyHash,
      BigInteger escrow) {
    byte[] offer =
        Hex.concat(
            o.miner,
            o.modelHash,
            new byte[] {(byte) o.precision},
            o.enclaveKey,
            leU128(o.minEscrow),
            leU32(o.maxTurns),
            leU32(o.maxDuration),
            leU32(o.reattestEvery),
            leU32(o.capacityHint),
            leU32(o.expiry),
            leU64(o.nonce));
    byte[] pre;
    if (o.feeProfile == null) {
      pre =
          Hex.concat(
              SPOT_ACCEPT_TAG,
              fixed(genesisHash, 32),
              Sr25519.publicKey(agentKey),
              offer,
              fixed(measuredRoot, 32),
              fixed(decodePolicyHash, 32),
              Sr25519.publicKey(agentKey),
              leU128(escrow),
              new byte[] {0});
    } else {
      pre =
          Hex.concat(
              PROFILED_ACCEPT_TAG,
              fixed(genesisHash, 32),
              Sr25519.publicKey(agentKey),
              new byte[] {(byte) (int) (long) o.feeProfile},
              offer,
              fixed(measuredRoot, 32),
              fixed(decodePolicyHash, 32),
              Sr25519.publicKey(agentKey),
              leU128(escrow),
              new byte[] {0});
    }
    return Sr25519.sign(agentKey, pre);
  }

  // ---- official indexer (signed offers for --via auto) ----

  public static CompletableFuture<List<Offer>> indexerOffers(
      String indexerUrl,
      byte[] genesis,
      ChainApi chain,
      byte[] miner,
      byte[] modelHash,
      int precision,
      BigInteger maxFlop,
      long head) {
    Map<String, String> q = new HashMap<>();
    q.put("miner", SS58.encode(miner));
    q.put("model", Hex.toHex0x(modelHash));
    q.put("minExpiry", String.valueOf(head + 1));
    q.put("limit", "100");
    StringBuilder qs = new StringBuilder();
    for (Map.Entry<String, String> e : q.entrySet()) {
      if (qs.length() > 0) qs.append('&');
      qs.append(e.getKey()).append('=').append(e.getValue());
    }
    String base = (indexerUrl == null ? DEFAULT_INDEXER : indexerUrl).replaceAll("/+$", "");
    return Http.get(base + "/api/session-offers?" + qs)
        .thenApply(
            r -> {
              List<Offer> out = new ArrayList<>();
              if (!r.ok()) return out;
              JSONObject j = Http.parseJson(r.body);
              JSONArray rows = j.optJSONArray("data");
              if (rows == null) return out;
              for (int i = 0; i < rows.length(); i++) {
                try {
                  JSONObject row = rows.getJSONObject(i);
                  JSONObject raw = row.getJSONObject("offer");
                  Offer o = new Offer();
                  o.miner = SS58.decode(raw.getString("miner"));
                  o.modelHash = Hex.decode(raw.getString("modelHash"));
                  o.enclaveKey = Hex.decode(raw.getString("enclaveKey"));
                  o.precision = raw.getInt("precision");
                  o.minEscrow = unsigned(raw.get("minEscrow"));
                  o.maxTurns = raw.getLong("maxTurns");
                  o.maxDuration = unsigned(raw.get("maxDuration")).longValue();
                  o.reattestEvery = raw.getLong("reattestEvery");
                  o.capacityHint = raw.getLong("capacityHint");
                  o.expiry = unsigned(raw.get("expiry")).longValue();
                  o.nonce = unsigned(raw.get("nonce"));
                  o.minerSignature = Hex.decode(row.getString("minerSignature"));
                  o.feeProfile =
                      raw.has("feeProfile") && !raw.isNull("feeProfile")
                          ? raw.getInt("feeProfile")
                          : null;
                  o.forward = raw.has("forward") && !raw.isNull("forward");
                  if (o.forward) continue;
                  if (o.expiry <= head
                      || o.maxTurns < 1
                      || o.maxTurns > ChainApi.MAX_SETTLEMENT_TURNS
                      || o.maxDuration <= 0
                      || o.minEscrow.compareTo(maxFlop) > 0) continue;
                  if (!Hex.eq(o.miner, miner)
                      || !Hex.eq(o.modelHash, modelHash)
                      || o.precision != precision) continue;
                  if (!verifyOffer(genesis, o)) continue;
                  out.add(o);
                } catch (Exception ignore) {
                }
              }
              return out;
            });
  }

  // ---- settle tracker ----

  private static volatile long trackerFetchedAt = 0;
  private static volatile Map<String, TrackerEntry> trackerMap = new HashMap<>();

  public static CompletableFuture<Map<String, TrackerEntry>> tracker(String url) {
    if (System.currentTimeMillis() - trackerFetchedAt < 300_000)
      return CompletableFuture.completedFuture(trackerMap);
    return timeoutFallback(
        Http.get(url == null ? DEFAULT_TRACKER_URL : url)
            .thenApply(
                r -> {
                  Map<String, TrackerEntry> map = new HashMap<>();
                  if (!r.ok()) return map;
                  JSONObject j = Http.parseJson(r.body);
                  JSONArray miners = j.optJSONArray("miners");
                  if (miners == null) return map;
                  for (int i = 0; i < miners.length(); i++) {
                    try {
                      JSONObject m = miners.getJSONObject(i);
                      String addr = m.optString("address", null);
                      if (addr == null || addr.length() != 48) continue;
                      TrackerEntry t = new TrackerEntry();
                      t.miner = SS58.decode(addr);
                      t.endpoint = m.optString("endpoint", null);
                      if (t.endpoint != null && !t.endpoint.startsWith("https://"))
                        t.endpoint = null;
                      JSONArray models = m.optJSONArray("models");
                      if (models != null)
                        for (int k = 0; k < models.length(); k++) t.models.add(models.getString(k));
                      t.settled1h = m.optLong("settled1h", 0);
                      t.opened24h = m.optLong("opened24h", 0);
                      t.rate24h = m.optDouble("successRate24h", Double.NaN);
                      map.put(SS58.encode(t.miner), t);
                    } catch (Exception ignore) {
                    }
                  }
                  trackerFetchedAt = System.currentTimeMillis();
                  trackerMap = map;
                  return map;
                }),
        new HashMap<>(),
        20_000);
  }

  /** Is the miner's HTTPS session endpoint answering at all? (Any HTTP reply counts.) */
  public static CompletableFuture<Boolean> endpointUp(String url) {
    if (url == null) return CompletableFuture.completedFuture(false);
    return Http.get(url).thenApply(r -> true).exceptionally(e -> false);
  }

  /** completeOnTimeout is API 31+ — emulate it with a daemon scheduler (minSdk 26). */
  private static final java.util.concurrent.ScheduledExecutorService TIMEOUT_SCHED =
      java.util.concurrent.Executors.newSingleThreadScheduledExecutor(
          r -> {
            Thread t = new Thread(r, "flop-timeout");
            t.setDaemon(true);
            return t;
          });

  static <T> CompletableFuture<T> timeoutFallback(CompletableFuture<T> f, T fallback, long ms) {
    CompletableFuture<T> out = new CompletableFuture<>();
    f.whenComplete(
        (v, e) -> {
          if (e != null) out.completeExceptionally(e);
          else out.complete(v);
        });
    TIMEOUT_SCHED.schedule(
        () -> out.complete(fallback), ms, java.util.concurrent.TimeUnit.MILLISECONDS);
    return out;
  }
}
