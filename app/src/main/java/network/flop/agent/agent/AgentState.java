package network.flop.agent.agent;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Persisted loop state — the loop-state.json port, persisted under filesDir. */
public final class AgentState {
    // miner track record
    public static class MinerStat {
        public String miner;
        public long ok, fail, lastFail;
        public String lastModel = "";
        public long lastSeen;

        public double rate() { return (ok + 1.0) / (ok + fail + 2.0); }

        public boolean proven() { return ok >= 2 && rate() >= 0.6; }
    }

    public List<MinerStat> stats = new ArrayList<>();
    public List<String> pending = new ArrayList<>();       // channel ids awaiting refund
    public static class PendingMeta {
        public String id, miner, model;
        public double escrow;
        public long startBlock, lastSeen;
    }
    public List<PendingMeta> pendingMeta = new ArrayList<>();
    public List<Long> claims = new ArrayList<>();          // claim times (ms)
    public double spent, spentSinceClaim, high, lowSince = -1;
    public String day = "";
    public int count;                                      // sessions today
    public List<Inflight> inflight = new ArrayList<>();

    public static class Inflight {
        public long startBlock;
        public String miner, escrow;
    }

    public transient String address; // convenience

    private static File file(Context ctx) { return new File(ctx.getFilesDir(), "loop-state.json"); }

    public static AgentState load(Context ctx) {
        try (FileInputStream fis = ctx.openFileInput("loop-state.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            JSONObject j = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            AgentState s = new AgentState();
            JSONArray st = j.optJSONArray("stats");
            if (st != null) for (int i = 0; i < st.length(); i++) {
                JSONObject m = st.getJSONObject(i);
                MinerStat ms = new MinerStat();
                ms.miner = m.getString("miner");
                ms.ok = m.optLong("ok"); ms.fail = m.optLong("fail"); ms.lastFail = m.optLong("lastFail");
                ms.lastModel = m.optString("model", ""); ms.lastSeen = m.optLong("lastSeen");
                s.stats.add(ms);
            }
            JSONArray p = j.optJSONArray("pending");
            if (p != null) for (int i = 0; i < p.length(); i++) s.pending.add(p.getString(i));
            JSONArray pm = j.optJSONArray("pendingMeta");
            if (pm != null) for (int i = 0; i < pm.length(); i++) {
                JSONObject m = pm.getJSONObject(i);
                PendingMeta meta = new PendingMeta();
                meta.id = m.getString("id"); meta.miner = m.optString("miner"); meta.model = m.optString("model");
                meta.escrow = m.optDouble("escrow"); meta.startBlock = m.optLong("startBlock"); meta.lastSeen = m.optLong("lastSeen");
                s.pendingMeta.add(meta);
            }
            JSONArray c = j.optJSONArray("claims");
            if (c != null) for (int i = 0; i < c.length(); i++) s.claims.add(c.getLong(i));
            s.spent = j.optDouble("spent"); s.spentSinceClaim = j.optDouble("spentSinceClaim");
            s.high = j.optDouble("high"); s.lowSince = j.optDouble("lowSince", -1);
            s.day = j.optString("day"); s.count = j.optInt("count");
            JSONArray inf = j.optJSONArray("inflight");
            if (inf != null) for (int i = 0; i < inf.length(); i++) {
                JSONObject o = inf.getJSONObject(i);
                Inflight in = new Inflight();
                in.startBlock = o.getLong("startBlock"); in.miner = o.getString("miner"); in.escrow = o.optString("escrow");
                s.inflight.add(in);
            }
            s.address = j.optString("address");
            return s;
        } catch (Exception e) {
            return new AgentState();
        }
    }

    public synchronized void save(Context ctx) {
        try {
            JSONObject j = new JSONObject();
            JSONArray st = new JSONArray();
            for (MinerStat m : stats) {
                JSONObject o = new JSONObject();
                o.put("miner", m.miner); o.put("ok", m.ok); o.put("fail", m.fail); o.put("lastFail", m.lastFail);
                o.put("model", m.lastModel); o.put("lastSeen", m.lastSeen);
                st.put(o);
            }
            j.put("stats", st);
            j.put("pending", new JSONArray(pending));
            JSONArray pm = new JSONArray();
            for (PendingMeta m : pendingMeta) {
                JSONObject o = new JSONObject();
                o.put("id", m.id); o.put("miner", m.miner); o.put("model", m.model);
                o.put("escrow", m.escrow); o.put("startBlock", m.startBlock); o.put("lastSeen", m.lastSeen);
                pm.put(o);
            }
            j.put("pendingMeta", pm);
            List<Long> recent = new ArrayList<>();
            for (Long t : claims) if (t > System.currentTimeMillis() - 24L * 3600_000) recent.add(t);
            claims = recent;
            j.put("claims", new JSONArray(claims));
            j.put("spent", spent); j.put("spentSinceClaim", spentSinceClaim);
            j.put("high", high); j.put("lowSince", lowSince == -1 ? -1 : lowSince);
            j.put("day", day); j.put("count", count);
            JSONArray inf = new JSONArray();
            for (Inflight i : inflight) {
                JSONObject o = new JSONObject();
                o.put("startBlock", i.startBlock); o.put("miner", i.miner); o.put("escrow", i.escrow);
                inf.put(o);
            }
            j.put("inflight", inf);
            if (address != null) j.put("address", address);
            try (FileOutputStream fos = ctx.openFileOutput("loop-state.json", Context.MODE_PRIVATE)) {
                fos.write(j.toString().getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignore) {
        }
    }

    public MinerStat stat(String miner) {
        for (MinerStat m : stats) if (m.miner.equals(miner)) return m;
        MinerStat m = new MinerStat();
        m.miner = miner;
        stats.add(m);
        return m;
    }

    public void recordOk(String miner, String model, double escrow) {
        MinerStat m = stat(miner);
        m.ok++;
        m.lastModel = model;
        spent += escrow;
        spentSinceClaim += escrow;
    }

    public void recordFail(String miner) {
        MinerStat m = stat(miner);
        m.fail++;
        m.lastFail = System.currentTimeMillis();
    }

    public boolean cooling(String miner, Config cfg) {
        MinerStat m = stat(miner);
        if (m.lastFail == 0) return false;
        long pause = m.proven() ? 30L * 60_000 : 6L * 3600_000; // proven: 30 min, unproven: 6 h
        return m.lastFail > System.currentTimeMillis() - pause;
    }
}
