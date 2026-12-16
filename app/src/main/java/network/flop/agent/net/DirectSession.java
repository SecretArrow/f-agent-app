package network.flop.agent.net;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import network.flop.agent.chain.Calls;
import network.flop.agent.chain.ChainApi;
import network.flop.agent.chain.ChainTypes;
import network.flop.agent.crypto.Hashing;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.SS58;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.sign.KeyPair;

/**
 * One verified chat session against a named miner — the Java port of the SDK's runDirectSession:
 * resolve identity → (offer | force) open → wait ack → verified turn + timing ack → checkpoint →
 * cooperative close (settle by the miner) with force_settle fallback and full refund recovery on
 * failure.
 */
public final class DirectSession {
  private static final SecureRandom RNG = new SecureRandom();
  private static final BigInteger FEE_CEILING =
      BigInteger.valueOf(50).multiply(BigInteger.TEN.pow(18));

  public final ChainApi chain;
  public final KeyPair walletKey;
  public final KeyPair sessionKey;
  public final String minerSs58, modelSlug, endpoint;
  public final byte[] agentPub, minerPub;
  private final Consumer<String> log;

  public byte[] channelId;
  public byte[] modelHash, measuredRoot, decodePolicyHash;
  public int precision;
  public BigInteger pricePerGn = BigInteger.ONE;

  public DirectSession(
      ChainApi chain,
      KeyPair walletKey,
      String minerSs58,
      String modelSlug,
      String endpoint,
      Consumer<String> log) {
    this.chain = chain;
    this.walletKey = walletKey;
    this.minerSs58 = minerSs58;
    this.modelSlug = modelSlug;
    this.endpoint = endpoint;
    this.log = log == null ? m -> {} : log;
    this.sessionKey = Sr25519.fromSeed(Sr25519.randomSeed());
    this.agentPub = Sr25519.publicKey(walletKey);
    this.minerPub = SS58.decode(minerSs58);
  }

  public static class SessionResult {
    public boolean settled;
    public boolean cooperative;
    public String reply;
    public String settleTx;
    public BigInteger escrow = BigInteger.ZERO;
    public byte[] channelId;
    public String failure;
    public boolean refunded;
  }

  /** Run one session end-to-end. The loop handles refunds of failed channels. */
  public CompletableFuture<SessionResult> run(
      BigInteger escrowRaw,
      String prompt,
      int maxTokens,
      int maxDurationBlocks,
      String via,
      String indexerUrl,
      long sessionTimeoutMs,
      Runnable heartbeat) {
    SessionResult result = new SessionResult();
    result.escrow = escrowRaw;
    long deadline = System.currentTimeMillis() + sessionTimeoutMs;
    CompletableFuture<SessionResult> work =
        execute(
            escrowRaw,
            prompt,
            maxTokens,
            maxDurationBlocks,
            via,
            indexerUrl,
            result,
            heartbeat,
            deadline);
    return timeoutOf(work, sessionTimeoutMs)
        .exceptionally(
            e -> {
              String msg = e.getMessage() != null ? e.getMessage() : String.valueOf(e);
              if (result.failure == null) result.failure = msg;
              result.settled = false;
              log.accept("session failed: " + msg);
              return result;
            });
  }

  static <T> CompletableFuture<T> timeoutOf(CompletableFuture<T> f, long ms) {
    ScheduledExecutorService ex =
        Executors.newSingleThreadScheduledExecutor(
            r -> {
              Thread t = new Thread(r, "flop-timeout");
              t.setDaemon(true);
              return t;
            });
    CompletableFuture<T> timeout = new CompletableFuture<>();
    ex.schedule(
        () ->
            timeout.completeExceptionally(
                new IllegalStateException("session timeout after " + ms + " ms")),
        ms,
        TimeUnit.MILLISECONDS);
    ex.shutdown();
    return f.applyToEither(timeout, x -> x);
  }

  private CompletableFuture<SessionResult> execute(
      BigInteger escrowRaw,
      String prompt,
      int maxTokens,
      int maxDurationBlocks,
      String via,
      String indexerUrl,
      SessionResult result,
      Runnable heartbeat,
      long deadline) {
    return resolveIdentity()
        .thenCompose(v -> feeGate())
        .thenCompose(v -> openChannel(escrowRaw, maxDurationBlocks, via, indexerUrl))
        .thenCompose(
            v -> {
              result.channelId = channelId;
              heartbeat.run();
              return waitAck(deadline);
            })
        .thenCompose(
            v -> {
              heartbeat.run();
              MinerSessionClient client = new MinerSessionClient(endpoint, channelId, sessionKey);
              return client
                  .info()
                  .thenCompose(
                      info -> {
                        if (!info.isReady)
                          throw new IllegalStateException("miner /session/info not ready");
                        if (info.minerAddress != null && !info.minerAddress.equals(minerSs58))
                          throw new IllegalStateException("miner /session/info miner mismatch");
                        Transcript.ModelIdentity ident = info.modelIdentity;
                        if (ident == null
                            || !Hex.eq(ident.modelHash, modelHash)
                            || !Hex.eq(ident.measuredRoot, measuredRoot)
                            || !Hex.eq(ident.decodePolicyHash, decodePolicyHash)
                            || ident.precision != precision)
                          throw new IllegalStateException(
                              "miner /session/info model identity mismatch");
                        byte[] enclaveKey = info.enclaveKey;
                        heartbeat.run();
                        return client
                            .openWithRetry()
                            .thenCompose(
                                n -> {
                                  heartbeat.run();
                                  byte[] input =
                                      MinerSessionClient.chatTurnEnvelope(
                                          modelSlug, prompt, maxTokens);
                                  AgentVerifier verifier =
                                      new AgentVerifier(
                                          channelId, enclaveKey, sessionKey, pricePerGn);
                                  BigInteger sendMs =
                                      BigInteger.valueOf(System.currentTimeMillis());
                                  return client
                                      .turn(input)
                                      .thenCompose(
                                          receipt -> {
                                            BigInteger recvMs =
                                                BigInteger.valueOf(System.currentTimeMillis());
                                            AgentVerifier.Fold fold =
                                                verifier.verifyAndFold(
                                                    input, receipt, sendMs, recvMs);
                                            heartbeat.run();
                                            return postAcks(client, verifier, fold, sendMs, recvMs)
                                                .thenCompose(
                                                    x ->
                                                        cooperativeClose(
                                                            client, verifier, escrowRaw))
                                                .thenApply(
                                                    settle -> {
                                                      result.settled = true;
                                                      result.cooperative = settle.cooperative;
                                                      result.settleTx = settle.txHash;
                                                      result.reply = fold.reply;
                                                      return result;
                                                    });
                                          });
                                });
                      });
            });
  }

  // ---------- identity ----------

  private CompletableFuture<Void> resolveIdentity() {
    MinerSessionClient probe = new MinerSessionClient(endpoint, new byte[32], sessionKey);
    return probe
        .info()
        .thenCompose(
            info -> {
              Transcript.ModelIdentity ident = info.modelIdentity;
              if (ident == null || !info.isReady)
                throw new IllegalStateException("miner /session/info lacks a ready model identity");
              byte[] mh = ident.modelHash;
              return chain
                  .model(mh)
                  .thenCompose(
                      entry -> {
                        if (entry == null || !entry.verified)
                          throw new IllegalStateException(
                              "model " + Hex.toHex0x(mh) + " is not Verified in the registry");
                        if (!entry.precisions.contains(ident.precision))
                          throw new IllegalStateException(
                              "precision not supported by the registered model");
                        return chain
                            .allowedPolicies(mh)
                            .thenCompose(
                                policies -> {
                                  boolean ok = false;
                                  for (byte[] p : policies)
                                    if (Hex.eq(p, ident.decodePolicyHash)) ok = true;
                                  if (!ok)
                                    throw new IllegalStateException(
                                        "decode policy not allowed for this model");
                                  return chain
                                      .measuredRoot(mh, ident.precision)
                                      .thenCompose(
                                          root -> {
                                            if (root == null || !Hex.eq(root, ident.measuredRoot))
                                              throw new IllegalStateException(
                                                  "measured root mismatch with the registry");
                                            modelHash = mh;
                                            measuredRoot = ident.measuredRoot;
                                            decodePolicyHash = ident.decodePolicyHash;
                                            precision = ident.precision;
                                            return chain
                                                .modelPricePerGn(mh)
                                                .thenAccept(
                                                    price -> {
                                                      if (price.signum() > 0) pricePerGn = price;
                                                    });
                                          });
                                });
                      });
            })
        .thenApply(v -> null);
  }

  // ---------- fee gate (SDK: 50x client ceiling) ----------

  private CompletableFuture<Void> feeGate() {
    return chain
        .feeMultiplier()
        .thenAccept(
            mult -> {
              if (mult.compareTo(FEE_CEILING) > 0)
                throw new IllegalStateException(
                    "fee multiplier above the 50x client ceiling — refusing to open");
            });
  }

  // ---------- open ----------

  private CompletableFuture<Void> openChannel(
      BigInteger escrow, int maxDuration, String via, String indexerUrl) {
    if ("force".equals(via)) return forceOpen(escrow, maxDuration);
    return chain
        .head()
        .thenCompose(
            head ->
                OffersClient.indexerOffers(
                        indexerUrl,
                        chain.genesis(),
                        chain,
                        minerPub,
                        modelHash,
                        precision,
                        escrow,
                        head)
                    .thenCompose(
                        offers -> {
                          for (OffersClient.Offer o : offers) {
                            if (o.maxDuration < maxDuration || o.minEscrow.compareTo(escrow) > 0)
                              continue;
                            if (o.feeProfile != null
                                && o.feeProfile != OffersClient.INDEXED_INFERENCE_FEE_PROFILE)
                              continue;
                            return openWithSignedOffer(o, escrow);
                          }
                          return forceOpen(escrow, maxDuration);
                        })
                    .thenCompose(v -> CompletableFuture.<Void>completedFuture(null))
                    .exceptionally(
                        e -> {
                          log.accept("indexer unavailable (" + e.getMessage() + ")");
                          return null;
                        }))
        .thenCompose(
            v ->
                channelId == null
                    ? forceOpen(escrow, maxDuration)
                    : CompletableFuture.completedFuture(null));
  }

  private CompletableFuture<Void> openWithSignedOffer(OffersClient.Offer o, BigInteger escrow) {
    byte[] agentSig =
        OffersClient.signOfferAcceptance(
            sessionKey, chain.genesis(), o, measuredRoot, decodePolicyHash, escrow);
    byte[] call =
        Calls.openChannelWithOffer(
            offerToCall(o),
            measuredRoot,
            decodePolicyHash,
            Sr25519.publicKey(sessionKey),
            escrow,
            agentSig);
    return submit(call, "openChannelWithOffer")
        .thenApply(
            r -> {
              for (ChainTypes.CcEvent e : r.ccEvents)
                if ("ChannelOpened".equals(e.name) && e.channelId != null) {
                  channelId = e.channelId;
                  return null;
                }
              throw new IllegalStateException(
                  "openChannelWithOffer failed: "
                      + (r.error != null ? r.error : "no ChannelOpened event"));
            });
  }

  private static Calls.Offer offerToCall(OffersClient.Offer o) {
    Calls.Offer c = new Calls.Offer();
    c.miner = o.miner;
    c.modelHash = o.modelHash;
    c.enclaveKey = o.enclaveKey;
    c.precision = o.precision;
    c.minEscrow = o.minEscrow;
    c.maxTurns = (int) o.maxTurns;
    c.maxDuration = (int) o.maxDuration;
    c.reattestEvery = (int) o.reattestEvery;
    c.capacityHint = (int) o.capacityHint;
    c.expiry = o.expiry;
    c.nonce = o.nonce;
    c.minerSignature = o.minerSignature;
    c.feeProfile = o.feeProfile == null ? null : (int) (long) o.feeProfile;
    return c;
  }

  private CompletableFuture<Void> forceOpen(BigInteger escrow, int maxDuration) {
    BigInteger nonceVal = new BigInteger(63, RNG);
    byte[] call =
        Calls.forceOpen(
            minerPub,
            modelHash,
            measuredRoot,
            decodePolicyHash,
            precision,
            Sr25519.publicKey(sessionKey),
            new Calls.Sla(1, maxDuration, 1),
            escrow,
            nonceVal);
    return submit(call, "forceOpen")
        .thenApply(
            r -> {
              for (ChainTypes.CcEvent e : r.ccEvents)
                if ("ForceOpenRequested".equals(e.name) && e.channelId != null) {
                  channelId = e.channelId;
                  return null;
                }
              throw new IllegalStateException(
                  "forceOpen failed: "
                      + (r.error != null ? r.error : "no ForceOpenRequested event"));
            });
  }

  // ---------- ack ----------

  private CompletableFuture<Void> waitAck(long deadline) {
    return chain
        .channel(channelId)
        .thenCompose(
            ch -> {
              if (ch == null)
                throw new IllegalStateException("opened channel missing from finalized state");
              if ("open".equals(ch.state)) return CompletableFuture.completedFuture(null);
              if ("pendingAck".equals(ch.state)) {
                if (System.currentTimeMillis() > deadline)
                  throw new IllegalStateException("miner acknowledgement timed out");
                try {
                  Thread.sleep(1000);
                } catch (InterruptedException e) {
                  Thread.currentThread().interrupt();
                }
                return waitAck(deadline);
              }
              throw new IllegalStateException("unexpected channel state " + ch.state);
            });
  }

  // ---------- per-turn verification (agent-client.js port) ----------

  static final class AgentVerifier {
    final byte[] channelId, enclaveKey;
    final KeyPair agentKey;
    final BigInteger pricePerGn;
    final Transcript.MerkleAccumulator accumulator = new Transcript.MerkleAccumulator();
    final List<Record> records = new ArrayList<>();
    int nextTurn;
    BigInteger aggregate = BigInteger.ZERO;

    static final class Record {
      MinerSessionClient.TurnReceipt receipt;
      byte[] leaf;
    }

    AgentVerifier(byte[] channelId, byte[] enclaveKey, KeyPair agentKey, BigInteger pricePerGn) {
      this.channelId = channelId;
      this.enclaveKey = enclaveKey;
      this.agentKey = agentKey;
      this.pricePerGn = pricePerGn;
    }

    static final class Fold {
      byte[] verifiedRoot;
      BigInteger aggregateGn;
      int turnsVerified;
      String reply;
    }

    Fold verifyAndFold(
        byte[] input, MinerSessionClient.TurnReceipt r, BigInteger sendMs, BigInteger recvMs) {
      if (r.turnIndex != nextTurn)
        throw new IllegalStateException(
            "unexpected turn index " + r.turnIndex + " (want " + nextTurn + ")");
      byte[] hIn = Hashing.blake2b256(input);
      boolean providerGrade =
          r.promptTokens != null
              && r.completionTokens != null
              && r.finishReason != null
              && r.modelIdentity != null;
      byte[] expectedHOut =
          providerGrade
              ? Transcript.turnEvidenceHash(
                  r.output, r.promptTokens, r.completionTokens, r.finishReason, r.modelIdentity)
              : Hashing.blake2b256(r.output);
      if (!Hex.eq(expectedHOut, r.hOut))
        throw new IllegalStateException("terminal evidence hash mismatch (h_out)");
      int ver = r.leafVersionCode();
      if (ver < 0) throw new IllegalStateException("unsupported leaf version " + r.leafVersion);
      byte[] zero = new byte[32];
      byte[] leaf =
          Transcript.leaf(
              ver,
              channelId,
              r.turnIndex,
              hIn,
              r.hOut,
              r.gN,
              ver >= 2 ? (r.decodePolicyHash == null ? zero : r.decodePolicyHash) : null,
              r.hIds,
              r.toplocCommitmentHash,
              r.minerRecvMs,
              r.minerDoneMs,
              r.latencyMs);
      if (!Sr25519.verify(enclaveKey, leaf, r.enclaveSig))
        throw new IllegalStateException("bad enclave signature");
      byte[] runningRoot = accumulator.push(leaf);
      if (!Hex.eq(runningRoot, r.runningRoot))
        throw new IllegalStateException("running root mismatch");
      Record rec = new Record();
      rec.receipt = r;
      rec.leaf = leaf;
      records.add(rec);
      nextTurn++;
      aggregate = aggregate.add(r.gN);

      Fold fold = new Fold();
      fold.verifiedRoot = runningRoot;
      fold.aggregateGn = aggregate;
      fold.turnsVerified = nextTurn;
      fold.reply = decodeOutput(r.output);
      return fold;
    }

    static String decodeOutput(byte[] output) {
      // FLOP-TURN-FRAMES-V1/V2 wrap the text in length-prefixed frames
      if (output.length > 24
          && output[0] == 'F'
          && output[1] == 'L'
          && output[2] == 'O'
          && output[3] == 'P'
          && output[4] == '-'
          && output[5] == 'T') {
        StringBuilder sb = new StringBuilder();
        int off = indexOfNul(output);
        while (off + 5 <= output.length) {
          int kind = output[off] & 0xFF;
          if (kind > 1) break;
          int len =
              ((output[off + 1] & 0xFF) << 24)
                  | ((output[off + 2] & 0xFF) << 16)
                  | ((output[off + 3] & 0xFF) << 8)
                  | (output[off + 4] & 0xFF);
          off += 5;
          if (off + len > output.length) break;
          if (kind == 0)
            sb.append(new String(output, off, len, java.nio.charset.StandardCharsets.UTF_8));
          off += len;
        }
        if (sb.length() > 0) return sb.toString();
      }
      return new String(output, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static int indexOfNul(byte[] output) {
      for (int i = 0; i < Math.min(output.length, 40); i++) if (output[i] == 0) return i + 1;
      return 0;
    }

    /** Post the per-turn ack (clears the fence) and the cumulative checkpoint. */
    CompletableFuture<Void> postAcks(
        MinerSessionClient client, Fold fold, BigInteger sendMs, BigInteger recvMs) {
      Record rec = records.get(records.size() - 1);
      String timingStatus = "Eligible";
      BigInteger scored = recvMs;
      BigInteger capped = rec.receipt.latencyMs.add(BigInteger.valueOf(350));
      if (scored.compareTo(capped) > 0) scored = capped;
      byte[] ackMsg =
          Transcript.turnAckMessage(channelId, rec.receipt.turnIndex, rec.leaf, sendMs, recvMs);
      byte[] ackSig = Sr25519.sign(agentKey, ackMsg);
      BigInteger finalScored = scored;
      return client
          .ack(rec.receipt.turnIndex, rec.leaf, sendMs, recvMs, timingStatus, finalScored, ackSig)
          .thenCompose(
              n -> {
                BigInteger payable =
                    Transcript.forceSettlePayable(
                        ChainApi.BASE_PER_TURN, nextTurn, aggregate, pricePerGn);
                byte[] ckptSig =
                    Sr25519.sign(
                        agentKey,
                        Transcript.receiptMessage(
                            channelId, fold.verifiedRoot, aggregate, payable));
                return client
                    .checkpoint(
                        fold.verifiedRoot, aggregate, payable, rec.receipt.turnIndex, ckptSig)
                    .thenApply(x -> null);
              });
    }
  }

  private CompletableFuture<Void> postAcks(
      MinerSessionClient client,
      AgentVerifier verifier,
      AgentVerifier.Fold fold,
      BigInteger sendMs,
      BigInteger recvMs) {
    return verifier
        .postAcks(client, fold, sendMs, recvMs)
        .exceptionally(
            e -> {
              log.accept("ack/checkpoint failed (non-fatal for close): " + e.getMessage());
              return null;
            });
  }

  // ---------- settlement ----------

  private static final class SettleOutcome {
    boolean cooperative;
    String txHash;
  }

  private CompletableFuture<SettleOutcome> cooperativeClose(
      MinerSessionClient client, AgentVerifier verifier, BigInteger escrow) {
    SettleOutcome out = new SettleOutcome();
    byte[] finalRoot = verifier.accumulator.root();
    BigInteger gn = verifier.aggregate;
    byte[] receiptSig =
        Sr25519.sign(sessionKey, Transcript.receiptMessage(channelId, finalRoot, gn, escrow));
    return client
        .close(finalRoot, gn, escrow, receiptSig, measuredRoot)
        .thenCompose(
            reply -> {
              if (reply != null && reply.txHash != null) {
                out.cooperative = true;
                out.txHash = reply.txHash;
                return CompletableFuture.completedFuture(out);
              }
              return forceSettle(verifier, out);
            })
        .exceptionally(
            e -> {
              log.accept("cooperative close failed (" + e.getMessage() + ") — force settling");
              try {
                return forceSettle(verifier, out).join();
              } catch (Exception e2) {
                throw new IllegalStateException("close and fallback failed: " + e2.getMessage());
              }
            });
  }

  private CompletableFuture<SettleOutcome> forceSettle(AgentVerifier verifier, SettleOutcome out) {
    byte[] finalRoot = verifier.accumulator.root();
    BigInteger gn = verifier.aggregate;
    int turns = verifier.nextTurn;
    BigInteger payable =
        Transcript.forceSettlePayable(ChainApi.BASE_PER_TURN, turns, gn, pricePerGn);
    List<Calls.VerifiedTurn> calls = new ArrayList<>();
    for (int i = 0; i < verifier.records.size(); i++) {
      MinerSessionClient.TurnReceipt r = verifier.records.get(i).receipt;
      byte[] leaf = verifier.records.get(i).leaf;
      Calls.VerifiedTurn t = new Calls.VerifiedTurn();
      t.leafVersion = r.leafVersionCode();
      t.turnIndex = r.turnIndex;
      t.hIn = Hashing.blake2b256(leaf); // hIn is folded inside the leaf; the pallet re-derives it
      t.hOut = r.hOut;
      t.gN = r.gN;
      t.decodePolicyHash = r.decodePolicyHash != null ? r.decodePolicyHash : new byte[32];
      t.hIds = r.hIds != null ? r.hIds : new byte[32];
      t.toplocCommitmentHash =
          r.toplocCommitmentHash != null ? r.toplocCommitmentHash : new byte[32];
      t.minerRecvMs = r.minerRecvMs;
      t.minerDoneMs = r.minerDoneMs;
      t.latencyMs = r.latencyMs;
      t.enclaveSig = r.enclaveSig;
      t.merklePath = verifier.accumulator.proof(i);
      calls.add(t);
    }
    byte[] sig =
        Sr25519.sign(sessionKey, Transcript.receiptMessage(channelId, finalRoot, gn, payable));
    byte[] call = Calls.settlement(true, channelId, finalRoot, gn, measuredRoot, sig, null, calls);
    return submit(call, "forceSettle")
        .thenApply(
            r -> {
              out.cooperative = false;
              if (r.success) out.txHash = Hex.toHex0x(r.txHash);
              else throw new IllegalStateException("forceSettle failed: " + r.error);
              return out;
            });
  }

  // ---------- tx submit with wallet nonce serialization ----------

  private volatile long walletNonce = -1;
  private final Object txLock = new Object();
  private final java.util.Queue<CompletableFuture<ChainApi.TxResult>> txChain =
      new java.util.concurrent.ConcurrentLinkedQueue<>();

  public void setWalletNonce(long nonce) {
    this.walletNonce = nonce;
  }

  private CompletableFuture<ChainApi.TxResult> submit(byte[] call, String what) {
    synchronized (txLock) {
      long nonce = walletNonce++;
      return chain.submit(
          walletKey, call, nonce, 128, BigInteger.ZERO, m -> log.accept("[" + what + "] " + m));
    }
  }
}
