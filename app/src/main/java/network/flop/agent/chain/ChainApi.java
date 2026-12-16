package network.flop.agent.chain;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.SS58;
import network.flop.agent.schnorrkel.sign.KeyPair;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * High-level FLOP chain operations over {@link SubstrateRpc}: balances, channels, fees, models,
 * offers nonces, events scan and signed extrinsic submission.
 *
 * <p>Runtime constants are pinned from the live testnet metadata (spec 1014049, 2026-12): blockTime
 * 1000 ms, basePerTurn 1, ackWindow 600, maxSettlementTurns 1024. Channel deadlines are read from
 * channel state itself, so these are planning hints only.
 */
public final class ChainApi {
  public static final String TESTNET_GENESIS =
      "0x918abd58fb16306b30ef3886514cfaebffecb4de43e82b6f8ec4795c43cfd800";
  public static final String RPC_MAIN = "wss://testnet.flop.network";
  public static final String RPC_FALLBACK = "wss://flop-testnet-rpc.publicnode.com";
  public static final long BLOCK_TIME_MS = 1000;
  public static final long BASE_PER_TURN = 1; // raw u128
  public static final int ACK_WINDOW = 600;
  public static final int MAX_SETTLEMENT_TURNS = 1024;
  public static final long CALIBRATION_LEASE_BLOCKS = 3600; // 1h lease (hwCalibration)

  public final SubstrateRpc rpc;
  private volatile int specVersion = 1014049, transactionVersion = 2;
  private volatile byte[] genesis = Hex.decode(TESTNET_GENESIS);

  public ChainApi(SubstrateRpc rpc) {
    this.rpc = rpc;
  }

  public void connect() throws Exception {
    rpc.connect(TESTNET_GENESIS);
    JSONObject rv =
        (JSONObject) rpc.request("state_getRuntimeVersion", null).get(30, TimeUnit.SECONDS);
    specVersion = rv.getInt("specVersion");
    transactionVersion = rv.getInt("transactionVersion");
    Object g = rpc.request("chain_getBlockHash", new Object[] {0}).get(30, TimeUnit.SECONDS);
    genesis = Hex.decode(String.valueOf(g));
  }

  public byte[] genesis() {
    return genesis;
  }

  public int specVersion() {
    return specVersion;
  }

  public int transactionVersion() {
    return transactionVersion;
  }

  // ---------- reads ----------

  public CompletableFuture<Long> head() {
    return rpc.request("chain_getHeader", null).thenApply(h -> jsonLong(h, "number"));
  }

  public CompletableFuture<String> finalizedHash() {
    return rpc.request("chain_getFinalizedHead", null).thenApply(Object::toString);
  }

  public CompletableFuture<Long> blockNumber(String hash) {
    return rpc.request("chain_getHeader", new Object[] {hash})
        .thenApply(h -> jsonLong(h, "number"));
  }

  public CompletableFuture<String> blockHash(long block) {
    return rpc.request("chain_getBlockHash", new Object[] {block}).thenApply(Object::toString);
  }

  /**
   * org.json getters throw checked JSONException on Android — keep lambdas clean via these bridges.
   */
  private static long jsonLong(Object o, String key) {
    try {
      return ((JSONObject) o).getLong(key);
    } catch (org.json.JSONException e) {
      throw new IllegalStateException("bad rpc payload: " + key, e);
    }
  }

  private static String jsonStr(JSONArray a, int i) {
    try {
      return a.getString(i);
    } catch (org.json.JSONException e) {
      throw new IllegalStateException("bad rpc payload", e);
    }
  }

  private CompletableFuture<byte[]> storage(byte[] key, String at) {
    Object[] params =
        at == null ? new Object[] {Hex.toHex0x(key)} : new Object[] {Hex.toHex0x(key), at};
    return rpc.request("state_getStorage", params)
        .thenApply(r -> r == null ? null : Hex.decode(String.valueOf(r)));
  }

  public CompletableFuture<ChainTypes.AccountInfo> account(byte[] pub32) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.systemAccount(pub32), h))
        .thenApply(b -> b == null ? new ChainTypes.AccountInfo() : ChainTypes.decodeAccount(b));
  }

  public CompletableFuture<BigInteger> freeBalance(byte[] pub32) {
    return account(pub32).thenApply(a -> a.free);
  }

  /** Fee multiplier as FixedU128 raw (10^18 = 1x). */
  public CompletableFuture<BigInteger> feeMultiplier() {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.transactionPaymentNextFeeMultiplier(), h))
        .thenApply(
            b -> b == null ? BigInteger.ZERO : new network.flop.agent.scale.ScaleReader(b).u128());
  }

  public CompletableFuture<ChainTypes.Channel> channel(byte[] id) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.computeChannelChannels(id), h))
        .thenApply(b -> b == null ? null : ChainTypes.decodeChannel(b));
  }

  public CompletableFuture<ChainTypes.BurstCap> burstCap(byte[] miner) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.hwCalibrationBenchmarkBurstCaps(miner), h))
        .thenApply(b -> b == null ? null : ChainTypes.decodeBurstCap(b));
  }

  public CompletableFuture<Boolean> minerCalibrated(byte[] miner) {
    return burstCap(miner)
        .thenCombine(
            head(),
            (cap, head) -> {
              if (cap == null || cap.acceptedAt == 0) return false;
              return head < cap.acceptedAt + CALIBRATION_LEASE_BLOCKS;
            });
  }

  public CompletableFuture<Boolean> usedOfferNonce(byte[] miner, BigInteger nonce) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.computeChannelUsedOfferNonces(miner, nonce), h))
        .thenApply(b -> b == null ? false : ChainTypes.decodeOptionPresence(b));
  }

  public CompletableFuture<ChainTypes.ModelEntry> model(byte[] modelHash) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.modelRegistryModels(modelHash), h))
        .thenApply(b -> b == null ? null : ChainTypes.decodeModel(b));
  }

  public CompletableFuture<List<byte[]>> allowedPolicies(byte[] modelHash) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.modelRegistryAllowedDecodePolicies(modelHash), h))
        .thenApply(b -> b == null ? new ArrayList<>() : ChainTypes.decodePolicies(b));
  }

  public CompletableFuture<byte[]> measuredRoot(byte[] modelHash, int precision) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.modelRegistryMeasuredRoots(modelHash, precision), h))
        .thenApply(b -> b == null ? null : ChainTypes.decodeMeasuredRoot(b));
  }

  public CompletableFuture<BigInteger> modelPricePerGn(byte[] modelHash) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.modelRegistryMarketStates(modelHash), h))
        .thenApply(
            b -> {
              if (b == null) return BigInteger.ONE;
              network.flop.agent.scale.ScaleReader r = new network.flop.agent.scale.ScaleReader(b);
              r.u64();
              r.u64();
              r.u32();
              r.u64(); // pending, available, pickup, completion
              return r.u128(); // epoch_price_per_gflop
            });
  }

  public CompletableFuture<Integer> inferenceFeeStatus() {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.validatorsInferenceFeeStatus(), h))
        .thenApply(b -> b == null ? null : ChainTypes.decodeInferenceFeeStatus(b));
  }

  public CompletableFuture<ChainTypes.AssetBalance> assetBalance(
      BigInteger assetId, byte[] account) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.assetsAccount(assetId, account), h))
        .thenApply(
            b -> b == null ? new ChainTypes.AssetBalance() : ChainTypes.decodeAssetAccount(b));
  }

  public CompletableFuture<ChainTypes.AssetMeta> assetMeta(BigInteger assetId) {
    return finalizedHash()
        .thenCompose(h -> storage(StorageKeys.assetsMetadata(assetId), h))
        .thenApply(b -> b == null ? null : ChainTypes.decodeAssetMeta(b));
  }

  /** Agent Voucher assets held by an account: {assetId → balance}. */
  public CompletableFuture<List<AssetHold>> voucherAssets(byte[] account) {
    CompletableFuture<String> keyPrefix =
        CompletableFuture.completedFuture(Hex.toHex0x(StorageKeys.prefix("Assets", "Account")));
    return keyPrefix.thenCompose(
        prefix ->
            rpc.request("state_getKeysPaged", new Object[] {prefix, "1000", null})
                .thenCompose(
                    k -> {
                      JSONArray keys = (JSONArray) k;
                      List<CompletableFuture<AssetHold>> holds = new ArrayList<>();
                      byte[] acctTail = StorageKeys.blake2Concat(account);
                      for (int i = 0; i < keys.length(); i++) {
                        byte[] key = Hex.decode(jsonStr(keys, i));
                        if (!endsWith(key, acctTail)) continue;
                        // key = prefix(32) ++ blake2(assetId 16)++assetId(16) ++ blake2(acct)+acct
                        byte[] idLe = Arrays.copyOfRange(key, 32 + 16 + 16, 32 + 16 + 16 + 16);
                        BigInteger assetId = new BigInteger(1, idLe);
                        holds.add(
                            assetBalance(assetId, account)
                                .thenApply(bal -> new AssetHold(assetId, bal.balance)));
                      }
                      return CompletableFuture.allOf(holds.toArray(new CompletableFuture[0]))
                          .thenApply(
                              v -> {
                                List<AssetHold> out = new ArrayList<>();
                                for (CompletableFuture<AssetHold> h2 : holds)
                                  if (!h2.join().balance.equals(BigInteger.ZERO))
                                    out.add(h2.join());
                                return out;
                              });
                    }));
  }

  public static class AssetHold {
    public final BigInteger assetId;
    public final BigInteger balance;

    AssetHold(BigInteger id, BigInteger bal) {
      assetId = id;
      balance = bal;
    }
  }

  private static boolean endsWith(byte[] data, byte[] suffix) {
    if (data.length < suffix.length) return false;
    for (int i = 0; i < suffix.length; i++)
      if (data[data.length - suffix.length + i] != suffix[i]) return false;
    return true;
  }

  // ---------- events ----------

  public CompletableFuture<byte[]> eventsAt(String blockHash) {
    return storage(StorageKeys.systemEvents(), blockHash);
  }

  /** Scan [from, to] blocks (paged) for computeChannel events; predicate filters candidates. */
  public CompletableFuture<List<BlockEvent>> scanCcEvents(long from, long to, int... eventIndexes) {
    List<BlockEvent> all = new ArrayList<>();
    CompletableFuture<Void> chain = CompletableFuture.completedFuture(null);
    long start = Math.max(from, to - 950);
    List<Long> blocks = new ArrayList<>();
    for (long b = start; b <= to; b++) blocks.add(b);
    for (int i = 0; i < blocks.size(); i += 16) {
      final List<Long> page = blocks.subList(i, Math.min(i + 16, blocks.size()));
      chain =
          chain.thenCompose(
              v -> {
                CompletableFuture[] futures = new CompletableFuture[page.size()];
                for (int j = 0; j < page.size(); j++) {
                  long blk = page.get(j);
                  futures[j] =
                      blockHash(blk)
                          .thenComposeAsync(
                              hash ->
                                  eventsAt(hash)
                                      .thenAccept(
                                          blob -> {
                                            if (blob == null) return;
                                            for (ChainTypes.CcEvent e :
                                                ChainTypes.scanCcEvents(blob, eventIndexes)) {
                                              BlockEvent be = new BlockEvent();
                                              be.block = blk;
                                              be.hash = hash;
                                              be.event = e;
                                              synchronized (all) {
                                                all.add(be);
                                              }
                                            }
                                          }));
                }
                return CompletableFuture.allOf(futures);
              });
    }
    return chain.thenApply(v -> all);
  }

  public static class BlockEvent {
    public long block;
    public String hash;
    public ChainTypes.CcEvent event;
  }

  /** Channels this wallet opened since fromBlock (verified on-chain to still exist and be ours). */
  public CompletableFuture<List<byte[]>> findMyChannels(long fromBlock, byte[] myPub) {
    return head()
        .thenCompose(
            to ->
                scanCcEvents(fromBlock, to, 0, 20)
                    .thenCompose(
                        events -> {
                          List<byte[]> ids = new ArrayList<>();
                          for (BlockEvent be : events) {
                            ChainTypes.CcEvent e = be.event;
                            byte[] candidate = e.channelId;
                            if (candidate == null) continue;
                            boolean mine =
                                e.index == 20
                                    ? Hex.eq(e.who1, myPub)
                                    : Hex.eq(e.who1, myPub) || Hex.eq(e.who2, myPub);
                            if (mine && !containsId(ids, candidate)) ids.add(candidate);
                          }
                          // verify each still exists and is ours
                          List<CompletableFuture<byte[]>> checks = new ArrayList<>();
                          for (byte[] id : ids) {
                            checks.add(
                                channel(id)
                                    .thenApply(
                                        ch -> ch != null && Hex.eq(ch.agent, myPub) ? id : null));
                          }
                          return CompletableFuture.allOf(checks.toArray(new CompletableFuture[0]))
                              .thenApply(
                                  v -> {
                                    List<byte[]> out = new ArrayList<>();
                                    for (CompletableFuture<byte[]> c : checks) {
                                      byte[] id = c.join();
                                      if (id != null) out.add(id);
                                    }
                                    return out;
                                  });
                        }));
  }

  private static boolean containsId(List<byte[]> ids, byte[] id) {
    for (byte[] x : ids) if (Hex.eq(x, id)) return true;
    return false;
  }

  /** Classify what happened to a channel that disappeared: refunded / settled / unknown. */
  public enum Gone {
    REFUNDED,
    SETTLED,
    UNKNOWN
  }

  public CompletableFuture<Gone> resolveGone(byte[] channelId, long fromBlock, long toBlock) {
    return scanCcEvents(fromBlock, toBlock, 21, 23, 24, 25, 0, 47)
        .thenApply(
            events -> {
              boolean refunded = false, settled = false;
              for (BlockEvent be : events) {
                if (!Hex.eq(be.event.channelId, channelId)) continue;
                switch (be.event.index) {
                  case 21:
                  case 25:
                  case 47:
                    refunded = true;
                    break; // expired / timed out / audit forfeited
                  case 23:
                  case 24:
                  case 0:
                    settled = true;
                    break; // settled / posted / opened-then-closed
                }
              }
              if (settled && !refunded) return Gone.SETTLED;
              if (refunded && !settled) return Gone.REFUNDED;
              return Gone.UNKNOWN;
            });
  }

  // ---------- submit ----------

  public static class TxResult {
    public byte[] txHash;
    public String inBlockHash; // finalized block hash
    public boolean finalized;
    public boolean success; // no dispatch error
    public String error; // dispatch error description
    public List<ChainTypes.CcEvent> ccEvents =
        new ArrayList<>(); // computeChannel events of this tx's block
  }

  /**
   * Sign (V4, mortal era) and submit a call; resolves when finalized or failed. Wallet transaction
   * serialization must be done by the caller (single-flight).
   */
  public CompletableFuture<TxResult> submit(
      KeyPair signer,
      byte[] call,
      long nonce,
      long eraBlocks,
      BigInteger tip,
      Consumer<String> logger) {
    return head()
        .thenCompose(
            current -> {
              byte[] era =
                  eraBlocks <= 0
                      ? Extrinsic.immortalEra()
                      : Extrinsic.mortalEra((int) eraBlocks, current);
              return blockHash(Math.max(0, current - 1))
                  .thenCompose(
                      blockHashForEra ->
                          submitSigned(signer, call, nonce, tip, era, blockHashForEra, logger));
            });
  }

  private CompletableFuture<TxResult> submitSigned(
      KeyPair signer,
      byte[] call,
      long nonce,
      BigInteger tip,
      byte[] era,
      String blockHash,
      Consumer<String> logger) {
    byte[] payload =
        Extrinsic.payload(
            call, era, nonce, tip, specVersion, transactionVersion, genesis, Hex.decode(blockHash));
    byte[] sig = Extrinsic.signPayload(signer, payload);
    byte[] signed = Extrinsic.assemble(signer, sig, call, era, nonce, tip);
    byte[] txHash = Extrinsic.txHash(signed);
    CompletableFuture<TxResult> result = new CompletableFuture<>();
    if (logger != null)
      logger.accept(
          "tx " + Hex.toHex0x(txHash).substring(0, 18) + "… submitted (" + callName(call) + ")");
    rpc.subscribe(
            "author_submitAndWatchExtrinsic",
            new Object[] {Hex.toHex0x(signed)},
            "author_unwatchExtrinsic",
            update -> {
              try {
                Object r = update.opt("result");
                if (r instanceof String) {
                  String s = (String) r;
                  if ("ready".equals(s) || "future".equals(s)) return;
                  // inBlock/finalized arrive as {"inBlock": "0x.."} in some clients
                }
                if (update.has("result") && update.opt("result") instanceof JSONObject) {
                  JSONObject o = update.getJSONObject("result");
                  String status =
                      o.has("inBlock") ? "inBlock" : o.has("finalized") ? "finalized" : null;
                  if (status != null) {
                    String block = o.getString(status);
                    if ("finalized".equals(status)) {
                      finishTx(txHash, block, result);
                    } else if (logger != null) {
                      logger.accept("tx included in block " + block.substring(0, 16) + "…");
                    }
                    return;
                  }
                }
                if (update.has("error")
                    || (update.opt("result") instanceof JSONObject
                        && ((JSONObject) update.opt("result")).has("error"))) {
                  JSONObject err =
                      update.has("error")
                          ? update.getJSONObject("error")
                          : ((JSONObject) update.opt("result")).getJSONObject("error");
                  TxResult t = new TxResult();
                  t.txHash = txHash;
                  t.error = describeDispatchError(err);
                  t.success = false;
                  result.complete(t);
                }
              } catch (Exception e) {
                result.completeExceptionally(e);
              }
            })
        .exceptionally(ex -> null);
    return result;
  }

  private void finishTx(byte[] txHash, String blockHash, CompletableFuture<TxResult> future) {
    eventsAt(blockHash)
        .thenAccept(
            blob -> {
              TxResult t = new TxResult();
              t.txHash = txHash;
              t.inBlockHash = blockHash;
              t.finalized = true;
              // dispatch error scan: system pallet (0) ExtrinsicFailed (1) — the
              // blob contains [0x00, 0x01, <DispatchError>]; module errors are
              // [0x03, moduleIdx, err0..3] inside. Detect failure generically.
              if (blob != null) {
                for (int pos = 0; pos + 2 <= blob.length; pos++) {
                  if ((blob[pos] & 0xFF) == 0 && (blob[pos + 1] & 0xFF) == 1) {
                    // candidate ExtrinsicFailed: dispatchError enum follows
                    byte[] de = Arrays.copyOfRange(blob, pos + 2, Math.min(blob.length, pos + 10));
                    t.success = false;
                    t.error = describeDispatchErrorBytes(de);
                    break;
                  }
                }
                if (t.success) {
                  for (ChainTypes.CcEvent e : ChainTypes.scanCcEvents(blob)) t.ccEvents.add(e);
                }
              }
              future.complete(t);
            })
        .exceptionally(
            ex -> {
              future.completeExceptionally(ex);
              return null;
            });
  }

  private String describeDispatchError(JSONObject err) {
    JSONObject de = err.optJSONObject("dispatchError");
    if (de == null) return err.toString();
    return describeDispatchError(de);
  }

  private String describeDispatchError(Object deObj) {
    if (deObj instanceof JSONObject) {
      JSONObject de = (JSONObject) deObj;
      if (de.has("module")) {
        JSONObject m = de.optJSONObject("module");
        return "module error "
            + (m != null ? m.optString("index") + ":" + m.optString("error") : "?");
      }
      return de.toString();
    }
    return String.valueOf(deObj);
  }

  private String describeDispatchErrorBytes(byte[] de) {
    if (de.length == 0) return "unknown error";
    int tag = de[0] & 0xFF;
    if (tag == 3 && de.length >= 6) return "module error " + (de[1] & 0xFF) + ":" + (de[2] & 0xFF);
    return "dispatch error tag " + tag;
  }

  private static String callName(byte[] call) {
    if (call.length < 2) return "call";
    if ((call[0] & 0xFF) == 103)
      switch (call[1] & 0xFF) {
        case 9:
          return "forceOpen";
        case 5:
          return "timeout";
        case 11:
          return "expireForceOpen";
        case 4:
          return "finalize";
        case 2:
          return "settle";
        case 3:
          return "forceSettle";
        case 1:
          return "topUp";
        case 25:
          return "openWithOffer";
      }
    if ((call[0] & 0xFF) == 30) return "batchAll";
    if ((call[0] & 0xFF) == 4) return "transfer";
    return "call";
  }

  public static String addr(byte[] pub32) {
    return SS58.encode(pub32);
  }
}
