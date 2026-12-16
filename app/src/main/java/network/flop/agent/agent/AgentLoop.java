package network.flop.agent.agent;

import android.content.Context;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import network.flop.agent.chain.Calls;
import network.flop.agent.chain.ChainApi;
import network.flop.agent.chain.ChainTypes;
import network.flop.agent.chain.SubstrateRpc;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.SS58;
import network.flop.agent.net.DirectSession;
import network.flop.agent.net.FaucetClient;
import network.flop.agent.net.Http;
import network.flop.agent.net.OffersClient;
import network.flop.agent.schnorrkel.sign.KeyPair;
import network.flop.agent.wallet.WalletStore;

/**
 * The FLOP agent loop — a faithful port of flop-agent-toolkit v8: a scheduler starting up to
 * PARALLEL sessions on different miners, a background refunder, the 3-claims/24h faucet strategy
 * (nonce-safe, Cloudflare-polite) and miner reputation with probe escrows, all in one foreground
 * service process.
 */
public final class AgentLoop {
  public interface Events {
    void onLog(String line);

    void onStatsChanged();

    void onSessionEvent(
        String kind, String detail); // settled / failed / refill / refund / pause / resume

    void onStatusChanged();
  }

  static final String[] PROMPTS = {
    "Explain in 3 sentences how a payment channel between an AI agent and a GPU miner works.",
    "Give 3 short tips for writing clear technical documentation.",
    "Summarize in 3 sentences why verifiable AI inference matters.",
    "Explain in 3 sentences what a validator does in a proof-of-stake network.",
    "List 3 practical uses of a small language model for a small business.",
  };

  public final Context ctx;
  public final Config cfg;
  public final WalletStore wallet;
  final Events events;
  final ExecutorService exec =
      Executors.newCachedThreadPool(
          r -> {
            Thread t = new Thread(r, "flop-loop");
            t.setDaemon(true);
            return t;
          });
  final Random rng = new Random();

  public ChainApi chain;
  public SubstrateRpc rpc;
  public KeyPair signer;
  public byte[] me;
  public AgentState state = new AgentState();

  public final AtomicBoolean running = new AtomicBoolean(false);
  public volatile String loopPhase =
      "idle"; // idle|starting|spending|paused-refill|waiting-fees|waiting-miner|refunding|stopped|error
  public volatile String loopDetail = "";
  public volatile double lastFree = -1, lastFeeMult = -1;
  public volatile int sessionsRunning = 0;
  public volatile long startedAt = 0, lastSessionAt = 0;

  static final Set<String> busy =
      Collections.synchronizedSet(new HashSet<>()); // miners in use (sharding)
  static final Map<String, Long> throttle = new ConcurrentHashMap<>(); // log throttling

  final AtomicLong pendingNonce = new AtomicLong(-1); // faucet reconciliation nonce
  long faucetRetryAt = 0; // earliest next claim attempt
  String claimHoldReason = null;

  public AgentLoop(Context ctx, Config cfg, WalletStore wallet, Events events) {
    this.ctx = ctx;
    this.cfg = cfg;
    this.wallet = wallet;
    this.events = events == null ? noop() : events;
  }

  static Events noop() {
    return new Events() {
      public void onLog(String line) {}

      public void onStatsChanged() {}

      public void onSessionEvent(String kind, String detail) {}

      public void onStatusChanged() {}
    };
  }

  // ---------- lifecycle ----------

  public void start() {
    if (running.get()) return;
    running.set(true);
    startedAt = System.currentTimeMillis();
    exec.execute(this::run);
  }

  public void stop() {
    running.set(false);
    loopPhase = "stopped";
    events.onStatusChanged();
    if (rpc != null)
      try {
        rpc.close();
      } catch (Exception ignore) {
      }
  }

  void log(String msg) {
    events.onLog(msg);
  }

  void event(String kind, String detail) {
    events.onSessionEvent(kind, detail);
    events.onStatsChanged();
  }

  void logEvery(String key, int seconds, String msg) {
    long now = System.currentTimeMillis();
    Long last = throttle.get(key);
    if (last != null && now - last < seconds * 1000L) return;
    throttle.put(key, now);
    log(msg);
  }

  void phase(String p, String detail) {
    loopPhase = p;
    loopDetail = detail == null ? "" : detail;
    events.onStatusChanged();
  }

  void run() {
    try {
      phase("starting", "connecting RPC");
      KeyPair pair = wallet.loadKeyPair();
      if (pair == null) throw new IllegalStateException("no wallet — import or create one first");
      signer = pair;
      me = network.flop.agent.crypto.Sr25519.publicKey(pair);
      String meSs58 = SS58.encode(me);
      state.address = meSs58;

      rpc = new SubstrateRpc(new String[] {cfg.rpc, cfg.rpcFallback}, Http.CLIENT);
      chain = new ChainApi(rpc);
      chain.connect();
      log("rpc " + rpc.currentUrl() + " · spec " + chain.specVersion() + " · wallet " + meSs58);

      state = AgentState.load(ctx);

      // recovery scan for channels left open by an interrupted run
      if (!state.inflight.isEmpty()) {
        long fromBlock = Long.MAX_VALUE;
        for (AgentState.Inflight i : state.inflight) fromBlock = Math.min(fromBlock, i.startBlock);
        phase("refunding", "scanning from block " + fromBlock);
        List<byte[]> found = chain.findMyChannels(fromBlock, me).get();
        for (byte[] id : found)
          if (!state.pending.contains(Hex.toHex0x(id))) state.pending.add(Hex.toHex0x(id));
        log("restart scan: " + found.size() + " open channel(s) queued for refund");
      }
      state.inflight.clear();
      state.save(ctx);

      exec.execute(this::refunder);
      exec.execute(this::faucetBot);
      scheduler();
    } catch (Exception e) {
      phase("error", e.getMessage());
      log("loop stopped: " + e.getMessage());
      running.set(false);
    }
  }

  // ---------- scheduler (main loop) ----------

  void scheduler() {
    long lastStart = 0;
    int promptIdx = 0;
    while (running.get()) {
      try {
        double free = chain.freeBalance(me).get().doubleValue() / 1e18;
        lastFree = free;
        if (free > state.high) state.high = free;
        pruneClaims();

        // refill arrived? (free rose ≥1 over the level recorded when we asked for a refill)
        if (state.lowSince >= 0 && free >= state.lowSince + 1) {
          state.claims.add(System.currentTimeMillis());
          double gained = free - state.lowSince;
          event(
              "refill",
              String.format(
                  Locale.US,
                  "+%.2f → %.2f FLOP (claim %d/%d in 24h). Resuming.",
                  gained,
                  free,
                  state.claims.size(),
                  cfg.maxClaims24h));
          state.lowSince = -1;
          state.high = free;
          state.spentSinceClaim = 0;
          claimHoldReason = null;
          state.save(ctx);
        }

        if (sessionsRunning >= cfg.parallel) {
          sleep(5);
          continue;
        }
        if (System.currentTimeMillis() - lastStart < cfg.staggerS * 1000L) {
          sleep(5);
          continue;
        }

        // fee gate
        BigInteger multRaw = chain.feeMultiplier().get();
        double mult = multRaw.doubleValue() / 1e18;
        lastFeeMult = mult;
        if (mult > cfg.maxFeeMult) {
          phase(
              "waiting-fees", String.format(Locale.US, "fee %.1fx > %.0fx", mult, cfg.maxFeeMult));
          logEvery(
              "feegate",
              600,
              String.format(
                  Locale.US,
                  "chain fee multiplier %.1fx > %.0fx — no new sessions",
                  mult,
                  cfg.maxFeeMult));
          sleep(cfg.feeWaitS);
          continue;
        }

        FeeMode mode = feeMode(mult);
        double floor = Math.max(cfg.escrowMin, mode.floor);
        double held = 0;
        synchronized (AgentLoop.class) {
          /* reserve tracking is implicit per-session */
        }
        double avail = free;
        double affordMax =
            Math.floor(Math.min(avail - cfg.reserve, avail / (1 + mode.resFrac)) * 100) / 100;
        double target =
            Math.min(
                cfg.escrowMax, Math.max(floor, Math.round(free * cfg.escrowFrac * 100) / 100.0));
        double escrowPlan = Math.min(target, affordMax);
        double spentSince = state.spentSinceClaim;
        boolean cantAfford = escrowPlan < floor;

        if (sessionsRunning > 0 && (cantAfford || state.lowSince >= 0)) {
          sleep(15);
          continue;
        }

        // claim strategy
        boolean earlyBonus =
            sessionsRunning == 0
                && state.claims.isEmpty()
                && spentSince >= 0.5
                && Math.floor(2 * spentSince) < 10
                && free < cfg.earlyClaimBelow;
        boolean pctStop = cfg.stopPct > 0 && free <= state.high * cfg.stopPct / 100;
        if (state.lowSince >= 0 || cantAfford || earlyBonus || pctStop) {
          if (state.claims.size() >= cfg.maxClaims24h && state.lowSince < 0) {
            long nextAt =
                state.claims.isEmpty() ? 0 : Collections.min(state.claims) + 24L * 3600_000;
            phase("paused-refill", "daily refill cap reached");
            logEvery(
                "capfull",
                1800,
                String.format(
                    Locale.US,
                    "balance %.2f, but %d refills already claimed in 24h — waiting until %s",
                    free,
                    state.claims.size(),
                    new java.util.Date(nextAt).toString().substring(11, 16) + " UTC"));
            sleep(600);
            continue;
          }
          if (state.lowSince < 0) {
            state.lowSince = free;
            String why =
                cantAfford
                    ? String.format(
                        Locale.US,
                        "cannot afford another %.2f+ FLOP session (%s fees)",
                        floor,
                        mode.name)
                    : earlyBonus
                        ? String.format(
                            Locale.US,
                            "first claim of the day: 10-FLOP minimum beats 2× %.2f",
                            spentSince)
                        : String.format(Locale.US, "≤%.0f%% of %.2f", cfg.stopPct, state.high);
            phase("paused-refill", why);
            event(
                "pause",
                String.format(
                    Locale.US,
                    "Balance %.2f FLOP, spent %.2f since last refill — %s. Asking the faucet for ~%.0f FLOP.",
                    free,
                    spentSince,
                    why,
                    Math.max(10, Math.floor(2 * spentSince))));
            claimHoldReason = why;
            state.save(ctx);
            faucetRetryAt = 0; // ask the faucet bot to try now
          }
          sleep(300);
          continue;
        }

        // daily cap
        String today = java.time.Instant.now().toString().substring(0, 10);
        if (!today.equals(state.day)) {
          state.day = today;
          state.count = 0;
        }
        if (state.count >= cfg.maxSessionsPerDay) {
          phase("paused-refill", "daily session cap reached");
          logEvery("daycap", 1800, "daily cap " + cfg.maxSessionsPerDay + " sessions reached");
          sleep(300);
          continue;
        }

        // pick a miner/offer
        phase("waiting-miner", "picking a miner");
        OfferPick pick = pickOffer(escrowPlan, floor, affordMax).get();
        if (pick == null) {
          logEvery(
              "nooffer",
              600,
              String.format(
                  Locale.US,
                  "no ready miner for escrow %.2f–%.2f right now — retry",
                  escrowPlan,
                  affordMax));
          sleep(busy.isEmpty() ? 120 : 30);
          continue;
        }

        double reserve = Math.max(cfg.reserve, pick.escrow * mode.resFrac);
        if (avail < pick.escrow + reserve) {
          logEvery(
              "afford",
              600,
              String.format(
                  Locale.US,
                  "escrow %.2f + reserve %.2f > available %.3f — waiting",
                  pick.escrow,
                  reserve,
                  avail));
          sleep(60);
          continue;
        }

        long startBlock = chain.head().get();
        state.count++;
        state.save(ctx);
        lastStart = System.currentTimeMillis();
        lastSessionAt = lastStart;
        String prompt = PROMPTS[promptIdx++ % PROMPTS.length];
        if (pick.model.toLowerCase().contains("qwen")) prompt += " /no_think";
        startSession(pick, prompt, startBlock);
        sleep(cfg.openHoldS + 5);
      } catch (Exception e) {
        if (running.get()) {
          log("error: " + e.getMessage() + " — retry in 2 min");
          sleep(120);
        }
      }
    }
    phase("stopped", "");
  }

  static class FeeMode {
    String name;
    double floor, resFrac;

    FeeMode(String n, double f, double r) {
      name = n;
      floor = f;
      resFrac = r;
    }
  }

  FeeMode feeMode(double mult) {
    if (mult > cfg.highFee) return new FeeMode("high", cfg.floorHigh, 0.40);
    if (mult >= cfg.lowFee) return new FeeMode("mid", cfg.floorMid, 0.20);
    return new FeeMode("low", cfg.escrowMin, 0.15);
  }

  void pruneClaims() {
    state.claims.removeIf(t -> t < System.currentTimeMillis() - 24L * 3600_000);
  }

  // ---------- offer picking (mesh + tracker + prefer, ranked) ----------

  public static class OfferPick {
    public String minerSs58, endpoint, model;
    public double escrow;
    public byte[] minerPub;
    public boolean proven, trackerGood;
  }

  java.util.concurrent.Future<OfferPick> pickOffer(
      double escrowPlan, double floor, double maxEscrow) {
    return exec.submit(
        () -> {
          List<String> models = cfg.models();
          Map<String, OffersClient.TrackerEntry> tracker =
              OffersClient.tracker(cfg.trackerUrl).get();
          Map<String, AgentState.MinerStat> statByMiner = new HashMap<>();
          for (AgentState.MinerStat s : state.stats) statByMiner.put(s.miner, s);
          Set<String> own = new HashSet<>(cfg.ownMinersList());

          List<OffersClient.Offer> offers;
          try {
            offers = OffersClient.meshOffers(cfg.offersUrl).get();
          } catch (Exception e) {
            offers = new ArrayList<>();
          }

          class Cand {
            OffersClient.Offer o;
            String miner;
            AgentState.MinerStat x;
            OffersClient.TrackerEntry t;
            boolean inFeed;
          }
          List<Cand> cands = new ArrayList<>();
          for (OffersClient.Offer o : offers) {
            if (o.endpoint == null || o.model == null || o.forward) continue;
            String miner = SS58.encode(o.miner);
            if (own.contains(miner) || busy.contains(miner)) continue;
            AgentState.MinerStat st = statByMiner.get(miner);
            if (state.cooling(miner, cfg)) continue;
            int rank = models.indexOf(o.model.toLowerCase());
            if (!models.isEmpty() && rank < 0) continue;
            if (!o.capacityFits || !o.routable) continue;
            if (o.freeSlots <= 0) continue;
            double minE = o.minEscrow.doubleValue() / 1e18;
            double probe =
                st != null && st.proven()
                    ? escrowPlan
                    : Math.min(escrowPlan, Math.max(floor, cfg.probeEscrow));
            double escrow = Math.max(probe, Math.ceil(minE * 100) / 100);
            if (escrow > maxEscrow || escrow > cfg.escrowMax) continue;
            OffersClient.TrackerEntry t = tracker.get(miner);
            boolean bad =
                t != null
                    && t.opened24h >= 20
                    && !Double.isNaN(t.rate24h)
                    && t.rate24h < cfg.trackBadRate;
            boolean okTrack = st == null || !bad || st.proven();
            if (!okTrack) continue;
            Cand c = new Cand();
            c.o = o;
            c.miner = miner;
            c.x = st;
            c.t = t;
            c.inFeed = true;
            cands.add(c);
          }

          // tracker-only live miners not in the feed (top 30, busiest first)
          List<OffersClient.TrackerEntry> live = new ArrayList<>();
          for (OffersClient.TrackerEntry t : tracker.values()) {
            if (t.endpoint != null
                && t.settled1h > 0
                && !Double.isNaN(t.rate24h)
                && t.rate24h >= cfg.trackMinRate) live.add(t);
          }
          live.sort((a, b) -> Long.compare(b.settled1h, a.settled1h));
          for (OffersClient.TrackerEntry t : live.subList(0, Math.min(30, live.size()))) {
            String miner = SS58.encode(t.miner);
            if (own.contains(miner) || busy.contains(miner)) continue;
            if (state.cooling(miner, cfg)) continue;
            boolean exists = false;
            for (Cand c : cands)
              if (c.miner.equals(miner)) {
                exists = true;
                break;
              }
            if (exists) continue;
            String model = null;
            for (String m : models)
              if (t.models.contains(m)) {
                model = m;
                break;
              }
            if (model == null) continue;
            Cand c = new Cand();
            c.miner = miner;
            c.x = statByMiner.get(miner);
            c.t = t;
            c.inFeed = false;
            // synthesize a lightweight offer with escrow = plan
            OffersClient.Offer o = new OffersClient.Offer();
            o.miner = t.miner;
            o.model = model;
            o.endpoint = t.endpoint;
            c.o = o;
            cands.add(c);
          }

          // rank: proven first (best rate), tracker-good, never-failed, model rank, feed/free
          Comparator<Cand> rank =
              Comparator.comparingInt((Cand c) -> c.x != null && c.x.proven() ? 0 : 1)
                  .thenComparingDouble((Cand c) -> c.x != null && c.x.proven() ? -c.x.rate() : 0.5)
                  .thenComparingInt(
                      (Cand c) ->
                          c.t != null && c.t.settled1h > 0 && c.t.rate24h >= cfg.trackMinRate
                              ? 0
                              : 1)
                  .thenComparingInt((Cand c) -> c.x != null && c.x.fail > 0 ? 1 : 0)
                  .thenComparingInt(
                      (Cand c) -> models.isEmpty() ? 0 : models.indexOf(c.o.model.toLowerCase()));
          cands.sort(rank);

          // check the endpoint answers before locking any escrow
          for (Cand c : cands.subList(0, Math.min(8, cands.size()))) {
            if (!Boolean.TRUE.equals(OffersClient.endpointUp(c.o.endpoint).get())) {
              log("skip " + c.o.endpoint + ": endpoint not answering");
              AgentState.MinerStat st = state.stat(c.miner);
              st.lastFail =
                  System.currentTimeMillis()
                      - Math.max(0, 6L * 3600_000 - 3600_000); // retry in ~1 h
              state.save(ctx);
              continue;
            }
            OfferPick p = new OfferPick();
            p.minerSs58 = c.miner;
            p.minerPub = c.o.miner;
            p.endpoint = c.o.endpoint;
            p.model = c.o.model;
            AgentState.MinerStat st = c.x;
            double minE = c.o.minEscrow == null ? 0 : c.o.minEscrow.doubleValue() / 1e18;
            double probe =
                st != null && st.proven()
                    ? escrowPlan
                    : Math.min(escrowPlan, Math.max(floor, cfg.probeEscrow));
            p.escrow = Math.max(probe, Math.ceil(minE * 100) / 100);
            p.proven = st != null && st.proven();
            p.trackerGood = c.t != null && c.t.settled1h > 0 && c.t.rate24h >= cfg.trackMinRate;
            return p;
          }
          return null;
        });
  }

  // ---------- one session ----------

  void startSession(OfferPick pick, String prompt, long startBlock) {
    busy.add(pick.minerSs58);
    sessionsRunning++;
    AgentState.Inflight inflight = new AgentState.Inflight();
    inflight.startBlock = startBlock;
    inflight.miner = pick.minerSs58;
    state.inflight.add(inflight);
    state.save(ctx);
    String tag = pick.minerSs58.substring(0, 8) + "…";
    log(
        String.format(
            Locale.US,
            "session #%d → %s %s, escrow %.2f%s · %d/%d running",
            state.count,
            pick.endpoint,
            pick.model,
            pick.escrow,
            pick.escrow < 3 ? " (probe)" : "",
            sessionsRunning,
            cfg.parallel));
    exec.execute(
        () -> {
          DirectSession ds =
              new DirectSession(
                  chain,
                  signer,
                  pick.minerSs58,
                  pick.model,
                  pick.endpoint,
                  m -> log("[" + tag + "] " + m));
          try {
            ds.setWalletNonce(chain.account(me).get().nonce);
            DirectSession.SessionResult r =
                ds.run(
                        BigInteger.valueOf(Math.round(pick.escrow * 1e18)),
                        prompt,
                        cfg.maxTokens,
                        cfg.maxDuration,
                        cfg.sessionVia,
                        cfg.indexerUrl,
                        cfg.sessionTimeoutS * 1000L,
                        () -> {})
                    .get();
            if (r.settled) {
              state.recordOk(pick.minerSs58, pick.model, pick.escrow);
              state.save(ctx);
              String reply = r.reply == null ? "" : r.reply.replaceAll("\\s+", " ");
              if (reply.length() > 120) reply = reply.substring(0, 120) + "…";
              event(
                  "settled",
                  String.format(
                      Locale.US,
                      "%.2f FLOP to %s %s — reply: %s",
                      pick.escrow,
                      tag,
                      pick.model,
                      reply));
              log(
                  String.format(
                      Locale.US,
                      "SETTLED ✅ %.2f FLOP to %s %s (tx %s) — total spent %.2f",
                      pick.escrow,
                      tag,
                      pick.model,
                      r.settleTx == null ? "?" : r.settleTx.substring(0, 18),
                      state.spent));
            } else {
              state.recordFail(pick.minerSs58);
              String fail = r.failure == null ? "no settle" : r.failure;
              log("session not settled: " + fail);
              if (r.channelId != null) {
                String id = Hex.toHex0x(r.channelId);
                if (!state.pending.contains(id)) state.pending.add(id);
                AgentState.PendingMeta meta = new AgentState.PendingMeta();
                meta.id = id;
                meta.miner = pick.minerSs58;
                meta.model = pick.model;
                meta.escrow = pick.escrow;
                meta.startBlock = startBlock;
                meta.lastSeen = chain.head().get();
                state.pendingMeta.add(meta);
                event(
                    "failed",
                    String.format(
                        Locale.US,
                        "%s — channel %s queued for refund (%s)",
                        fail,
                        id.substring(0, 12) + "…",
                        tag));
              } else {
                event("failed", fail + " (" + tag + ")");
              }
              state.save(ctx);
            }
          } catch (Exception e) {
            state.recordFail(pick.minerSs58);
            log("session error: " + e.getMessage());
            event("failed", e.getMessage() + " (" + tag + ")");
          } finally {
            busy.remove(pick.minerSs58);
            sessionsRunning--;
            state.inflight.removeIf(i -> pick.minerSs58.equals(i.miner));
            state.save(ctx);
            events.onStatsChanged();
          }
        });
  }

  // ---------- refunder (background) ----------

  void refunder() {
    while (running.get()) {
      try {
        List<String> done = new ArrayList<>();
        List<RefundDue> due = new ArrayList<>();
        for (String idHex : state.pending) {
          byte[] id = Hex.decode(idHex);
          ChainTypes.Channel ch = chain.channel(id).get();
          if (ch == null) {
            resolveGone(id, idHex);
            done.add(idHex);
            continue;
          }
          if (!Hex.eq(ch.agent, me)) {
            done.add(idHex);
            continue;
          }
          long head = chain.head().get();
          if ("open".equals(ch.state)) {
            long deadline = ch.openedAt + ch.maxDuration + 30;
            if (head >= deadline) due.add(new RefundDue(id, "timeout", ch.escrowFlop(), null));
            else
              logEvery(
                  "dl-" + idHex,
                  600,
                  String.format(
                      Locale.US,
                      "refund queue: %s… open, escrow %.2f — refund at block %d (now %d)",
                      idHex.substring(0, 12),
                      ch.escrowFlop(),
                      deadline,
                      head));
          } else if ("pendingAck".equals(ch.state)) {
            long deadline = ch.openedAt + ChainApi.ACK_WINDOW + 5;
            if (head >= deadline)
              due.add(new RefundDue(id, "expireForceOpen", ch.escrowFlop(), null));
            else
              logEvery(
                  "dl-" + idHex,
                  600,
                  String.format(
                      Locale.US,
                      "refund queue: %s… pendingAck, escrow %.2f — refund at block %d (now %d)",
                      idHex.substring(0, 12),
                      ch.escrowFlop(),
                      deadline,
                      head));
          } else if ("settling".equals(ch.state)) {
            long end = ch.settling != null ? ch.settling.challengeEnd : 0;
            if (end > 0 && head > end + 5) due.add(new RefundDue(id, "finalize", 0, null));
            else
              logEvery(
                  "st-" + idHex,
                  1800,
                  "refund queue: "
                      + idHex.substring(0, 12)
                      + "… settling — waiting for the challenge window");
          } else {
            // closed / otherwise gone
            resolveGone(id, idHex);
            done.add(idHex);
          }
        }
        for (String d : done) {
          state.pending.remove(d);
          state.pendingMeta.removeIf(m -> m.id.equals(d));
        }
        if (!due.isEmpty()) refundDue(due);
        state.save(ctx);
      } catch (Exception e) {
        logEvery("refunder-err", 300, "refunder: " + e.getMessage());
      }
      sleep(cfg.refundPollS);
    }
  }

  static class RefundDue {
    byte[] id;
    String method;
    double escrow;

    RefundDue(byte[] id, String method, double escrow, Object none) {
      this.id = id;
      this.method = method;
      this.escrow = escrow;
    }
  }

  void resolveGone(byte[] id, String idHex) {
    try {
      long from = head0(idHex);
      ChainApi.Gone g = chain.resolveGone(id, Math.max(1, from - 900), chain.head().get()).get();
      AgentState.PendingMeta meta = null;
      for (AgentState.PendingMeta m : state.pendingMeta) if (m.id.equals(idHex)) meta = m;
      if (g == ChainApi.Gone.SETTLED && meta != null) {
        state.recordOk(meta.miner, meta.model, meta.escrow);
        log(
            String.format(
                Locale.US,
                "LATE SETTLED ✅ %.2f FLOP to %s… (miner closed after we gave up)",
                meta.escrow,
                meta.miner.substring(0, 8)));
        event(
            "settled-late",
            String.format(
                Locale.US,
                "%.2f FLOP late-settled to %s…",
                meta.escrow,
                meta.miner.substring(0, 8)));
      } else if (g == ChainApi.Gone.REFUNDED) {
        if (state.lowSince >= 0 && meta != null) state.lowSince += meta.escrow;
        log("channel " + idHex.substring(0, 12) + "… refunded (escrow back)");
      } else {
        log("channel " + idHex.substring(0, 12) + "… closed, outcome not identified");
      }
      state.pendingMeta.removeIf(m -> m.id.equals(idHex));
    } catch (Exception e) {
      log("resolveGone(" + idHex.substring(0, 12) + "…): " + e.getMessage());
    }
  }

  long head0(String idHex) {
    for (AgentState.PendingMeta m : state.pendingMeta) if (m.id.equals(idHex)) return m.startBlock;
    return 0;
  }

  void refundDue(List<RefundDue> due) {
    try {
      double mult = chain.feeMultiplier().get().doubleValue() / 1e18;
      if (mult > cfg.maxFeeMult) {
        logEvery(
            "refund-fee",
            600,
            String.format(
                Locale.US,
                "refund queue: %d channel(s) refundable but fee %.1fx > %.0fx — waiting",
                due.size(),
                mult,
                cfg.maxFeeMult));
        return;
      }
      // finalize first, then the biggest escrows
      due.sort(
          (a, b) -> (b.method.equals("finalize") ? 1 : 0) - (a.method.equals("finalize") ? 1 : 0));
      List<RefundDue> pick = due.subList(0, Math.min(due.size(), cfg.refundBatch));
      List<byte[]> calls = new ArrayList<>();
      for (RefundDue d : pick) {
        calls.add(
            "timeout".equals(d.method)
                ? Calls.timeout(d.id)
                : "expireForceOpen".equals(d.method)
                    ? Calls.expireForceOpen(d.id)
                    : Calls.finalize(d.id));
      }
      byte[] call = calls.size() == 1 ? calls.get(0) : Calls.batchAll(calls);
      long nonce = chain.account(me).get().nonce;
      ChainApi.TxResult r =
          chain.submit(signer, call, nonce, 128, BigInteger.ZERO, m -> log("[refund] " + m)).get();
      if (r.success) {
        double refunded = 0;
        for (RefundDue d : pick) {
          if (!"finalize".equals(d.method)) refunded += d.escrow;
          String idHex = Hex.toHex0x(d.id);
          state.pending.remove(idHex);
          if (state.lowSince >= 0) state.lowSince += d.escrow;
          for (AgentState.PendingMeta m : new ArrayList<>(state.pendingMeta))
            if (m.id.equals(idHex) && "finalize".equals(d.method)) {
              // miner claimed the channel via finalize: count like a late settle
              state.recordOk(m.miner, m.model, m.escrow);
              event(
                  "settled-late",
                  String.format(
                      Locale.US,
                      "%.2f FLOP settled via finalize (%s…)",
                      m.escrow,
                      m.miner.substring(0, 8)));
            }
          state.pendingMeta.removeIf(m -> m.id.equals(idHex));
        }
        String label = pick.size() == 1 ? pick.get(0).method : "batchAll(" + pick.size() + ")";
        event(
            "refund",
            String.format(
                Locale.US,
                "%s finalized — %.2f FLOP back (tx %s…)",
                label,
                refunded,
                Hex.toHex0x(r.txHash).substring(2, 16)));
      } else {
        log("refund failed: " + r.error + " — retry in 5 min");
      }
    } catch (Exception e) {
      log("refund error: " + e.getMessage() + " — retry in 5 min");
    }
  }

  // ---------- faucet bot (nonce-safe, polite delays) ----------

  void faucetBot() {
    FaucetClient faucet = new FaucetClient(cfg.faucetEndpoint, signer, me);
    long backoffMs = 180_000;
    while (running.get()) {
      try {
        long now = System.currentTimeMillis();
        if (now < faucetRetryAt) {
          sleep(30);
          continue;
        }
        if (state.lowSince < 0 && !state.claims.isEmpty()) {
          // nothing to claim yet — check again in a while
          sleep(120);
          continue;
        }
        if (state.lowSince < 0
            && state.claims.isEmpty()
            && lastFree < cfg.earlyClaimBelow
            && lastFree >= 0
            && state.spentSinceClaim >= 0.5) {
          // early bonus claim window — allowed (the scheduler decides; here we act on its signals)
        }
        if (state.lowSince < 0) {
          sleep(120);
          continue;
        }

        FaucetClient.ClaimResult r =
            faucet.claim(pendingNonce.get() >= 0 ? String.valueOf(pendingNonce.get()) : null).get();
        if (r.success) {
          event(
              "faucet",
              String.format(
                  Locale.US,
                  "CLAIMED ✅ %d FLOP (tx %s…, %s)",
                  r.amount,
                  r.txHash == null ? "?" : r.txHash.substring(2, 14),
                  r.transferStatus == null ? "unconfirmed" : r.transferStatus));
          pendingNonce.set(-1);
          backoffMs = 180_000;
          faucetRetryAt = now + (600 + rng.nextInt(300)) * 1000L; // 10–15 min
          continue;
        }
        String msg = r.error == null ? "?" : r.error;
        if (r.outcome != null && r.outcome.equals("unknown")) {
          if (r.nonce != null) pendingNonce.set(Long.parseLong(r.nonce));
          log(
              "faucet outcome unknown (nonce "
                  + r.nonce
                  + ") — will reconcile with the same nonce");
          faucetRetryAt = now + backoffMs;
          backoffMs = Math.min(1_800_000, backoffMs * 2);
        } else if ("faucet_busy".equals(r.reason)) {
          long wait = r.retryAfterSeconds != null ? r.retryAfterSeconds : 200;
          faucetRetryAt = now + Math.max(180_000, Math.min(1_800_000, wait * 1000L));
          logEvery("faucet-busy", 600, "faucet busy — retry in " + (wait) + " s");
        } else if ("daily_cap".equals(r.reason) || "agent_daily_cap".equals(r.reason)) {
          long waitMs = 3600_000;
          if (r.nextFreeAt != null)
            waitMs = Math.max(60_000, FaucetClient.nextFreeMs(r.nextFreeAt) - now + 120_000);
          faucetRetryAt = now + waitMs;
          log(
              String.format(
                  Locale.US, "faucet cap: %s — next try in %d min", r.reason, waitMs / 60000));
        } else if (msg.contains("spend missing")
            || msg.toLowerCase().contains("insufficient approved")) {
          faucetRetryAt = now + (1200 + rng.nextInt(300)) * 1000L; // 20–25 min
          logEvery(
              "faucet-spend", 900, "faucet needs settled spend — waiting for a session to settle");
        } else {
          faucetRetryAt =
              now
                  + Math.max(
                      180_000,
                      Math.min(
                          1_800_000,
                          (r.retryAfterSeconds != null ? r.retryAfterSeconds * 1000L : 240_000L)));
          logEvery("faucet-err", 300, "faucet: " + msg);
        }
      } catch (Exception e) {
        faucetRetryAt = System.currentTimeMillis() + (180 + rng.nextInt(61)) * 1000L;
        logEvery("faucet-bot-err", 300, "faucet bot: " + e.getMessage());
      }
    }
  }

  static void sleep(long seconds) {
    try {
      Thread.sleep(seconds * 1000L);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  // ---------- manual actions from the UI ----------

  public java.util.concurrent.Future<String> manualClaim() {
    return exec.submit(
        () -> {
          FaucetClient faucet = new FaucetClient(cfg.faucetEndpoint, signer, me);
          FaucetClient.ClaimResult r = faucet.claim(null).get();
          return r.success
              ? String.format(Locale.US, "Claimed %d FLOP (tx %s)", r.amount, r.txHash)
              : "Claim refused: " + (r.error == null ? "?" : r.error);
        });
  }

  public java.util.concurrent.Future<String> manualRefund(String channelHex) {
    return exec.submit(
        () -> {
          byte[] id = Hex.decode(channelHex);
          if (!channelHex.matches("^0x[0-9a-fA-F]{64}$"))
            return "channel id must be 0x + 64 hex chars";
          if (!state.pending.contains(channelHex)) state.pending.add(channelHex);
          state.save(ctx);
          return "Queued " + channelHex.substring(0, 14) + "… for refund";
        });
  }

  public java.util.concurrent.Future<String> transfer(final String toSs58, final double keepFlop) {
    return exec.submit(
        () -> {
          byte[] to = SS58.decode(toSs58);
          ChainTypes.AccountInfo acc = chain.account(me).get();
          double free = acc.free.doubleValue() / 1e18;
          long nonce = acc.nonce;
          double keep = keepFlop;
          BigInteger amount = BigInteger.valueOf(Math.round((free - keep) * 1e18));
          if (amount.signum() <= 0)
            return "nothing to send after keeping " + keepFlop + " FLOP reserve";
          byte[] call = Calls.transferKeepAlive(to, amount);
          ChainApi.TxResult r = chain.submit(signer, call, nonce, 128, BigInteger.ZERO, null).get();
          return r.success
              ? String.format(
                  Locale.US,
                  "sent %.4f FLOP to %s (tx %s…)",
                  amount.doubleValue() / 1e18,
                  toSs58.substring(0, 10) + "…",
                  Hex.toHex0x(r.txHash).substring(2, 16))
              : "transfer failed: " + r.error;
        });
  }

  public void resetFails() {
    for (AgentState.MinerStat m : state.stats) {
      m.fail = 0;
      m.lastFail = 0;
    }
    state.count = 0;
    state.save(ctx);
    events.onStatsChanged();
  }
}
