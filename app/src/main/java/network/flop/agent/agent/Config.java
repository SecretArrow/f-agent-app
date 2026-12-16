package network.flop.agent.agent;

import android.content.Context;
import android.content.SharedPreferences;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.List;

/** Agent configuration — the flop.env defaults the CLI loop uses, editable in Settings. */
public final class Config {
    public String rpc = "wss://testnet.flop.network";
    public String rpcFallback = "wss://flop-testnet-rpc.publicnode.com";
    public String offersUrl = "https://flopmesh.com/api/session-offers";
    public String indexerUrl = "https://mailbox.testnet.flop.network";
    public String trackerUrl = "https://flop.trackingport.com/api/miners";
    public String faucetEndpoint = "https://faucet.flop.network";
    public String sessionVia = "auto";
    public String modelRank = "qwen/qwen3-8b,qwen/qwen3-14b,qwen/qwen3-4b,qwen/qwen3-32b-fp8";

    public int parallel = 2;
    public int staggerS = 60;
    public int openHoldS = 30;

    public double escrowMin = 0.5, escrowMax = 6, escrowFrac = 0.33, reserve = 0.8;
    public double floorMid = 1.5, floorHigh = 3.3;
    public double maxFeeMult = 30, highFee = 45, lowFee = 20;
    public int feeWaitS = 60;

    public int maxClaims24h = 3;
    public double earlyClaimBelow = 15;
    public int maxSessionsPerDay = 60;
    public double probeEscrow = 0;
    public double stopPct = 0;

    public int maxTokens = 120;
    public int maxDuration = 300;       // seconds (blocks)
    public int sessionTimeoutS = 600;
    public int refundPollS = 30;
    public int refundBatch = 16;
    public double trackMinRate = 0.7, trackBadRate = 0.4;
    public String ownMiners = "";        // ss58 list, comma/space separated
    public String preferMiners = "";     // "ss58@https://endpoint@model" entries

    public boolean notifications = true;
    public boolean notifySettles = true;
    public boolean notifyRefills = true;
    public boolean notifyRefunds = true;
    public boolean notifyErrors = true;

    public static Config load(Context ctx) {
        Config c = new Config();
        SharedPreferences p = ctx.getSharedPreferences("flop_config", Context.MODE_PRIVATE);
        c.rpc = p.getString("rpc", c.rpc);
        c.rpcFallback = p.getString("rpcFallback", c.rpcFallback);
        c.offersUrl = p.getString("offersUrl", c.offersUrl);
        c.indexerUrl = p.getString("indexerUrl", c.indexerUrl);
        c.trackerUrl = p.getString("trackerUrl", c.trackerUrl);
        c.faucetEndpoint = p.getString("faucetEndpoint", c.faucetEndpoint);
        c.sessionVia = p.getString("sessionVia", c.sessionVia);
        c.modelRank = p.getString("modelRank", c.modelRank);
        c.parallel = p.getInt("parallel", c.parallel);
        c.staggerS = p.getInt("staggerS", c.staggerS);
        c.openHoldS = p.getInt("openHoldS", c.openHoldS);
        c.escrowMin = dbl(p, "escrowMin", c.escrowMin);
        c.escrowMax = dbl(p, "escrowMax", c.escrowMax);
        c.escrowFrac = dbl(p, "escrowFrac", c.escrowFrac);
        c.reserve = dbl(p, "reserve", c.reserve);
        c.floorMid = dbl(p, "floorMid", c.floorMid);
        c.floorHigh = dbl(p, "floorHigh", c.floorHigh);
        c.maxFeeMult = dbl(p, "maxFeeMult", c.maxFeeMult);
        c.highFee = dbl(p, "highFee", c.highFee);
        c.lowFee = dbl(p, "lowFee", c.lowFee);
        c.feeWaitS = p.getInt("feeWaitS", c.feeWaitS);
        c.maxClaims24h = p.getInt("maxClaims24h", c.maxClaims24h);
        c.earlyClaimBelow = dbl(p, "earlyClaimBelow", c.earlyClaimBelow);
        c.maxSessionsPerDay = p.getInt("maxSessionsPerDay", c.maxSessionsPerDay);
        c.probeEscrow = dbl(p, "probeEscrow", c.probeEscrow);
        c.stopPct = dbl(p, "stopPct", c.stopPct);
        c.maxTokens = p.getInt("maxTokens", c.maxTokens);
        c.maxDuration = p.getInt("maxDuration", c.maxDuration);
        c.sessionTimeoutS = p.getInt("sessionTimeoutS", c.sessionTimeoutS);
        c.refundPollS = p.getInt("refundPollS", c.refundPollS);
        c.refundBatch = p.getInt("refundBatch", c.refundBatch);
        c.trackMinRate = dbl(p, "trackMinRate", c.trackMinRate);
        c.trackBadRate = dbl(p, "trackBadRate", c.trackBadRate);
        c.ownMiners = p.getString("ownMiners", c.ownMiners);
        c.preferMiners = p.getString("preferMiners", c.preferMiners);
        c.notifications = p.getBoolean("notifications", c.notifications);
        c.notifySettles = p.getBoolean("notifySettles", c.notifySettles);
        c.notifyRefills = p.getBoolean("notifyRefills", c.notifyRefills);
        c.notifyRefunds = p.getBoolean("notifyRefunds", c.notifyRefunds);
        c.notifyErrors = p.getBoolean("notifyErrors", c.notifyErrors);
        return c;
    }

    static double dbl(SharedPreferences p, String k, double d) {
        String s = p.getString(k, null);
        if (s == null) return d;
        try { return new BigDecimal(s).doubleValue(); } catch (Exception e) { return d; }
    }

    public void save(Context ctx) {
        SharedPreferences p = ctx.getSharedPreferences("flop_config", Context.MODE_PRIVATE);
        SharedPreferences.Editor e = p.edit();
        e.putString("rpc", rpc); e.putString("rpcFallback", rpcFallback);
        e.putString("offersUrl", offersUrl); e.putString("indexerUrl", indexerUrl);
        e.putString("trackerUrl", trackerUrl); e.putString("faucetEndpoint", faucetEndpoint);
        e.putString("sessionVia", sessionVia); e.putString("modelRank", modelRank);
        e.putInt("parallel", parallel); e.putInt("staggerS", staggerS); e.putInt("openHoldS", openHoldS);
        put(e, "escrowMin", escrowMin); put(e, "escrowMax", escrowMax); put(e, "escrowFrac", escrowFrac);
        put(e, "reserve", reserve); put(e, "floorMid", floorMid); put(e, "floorHigh", floorHigh);
        put(e, "maxFeeMult", maxFeeMult); put(e, "highFee", highFee); put(e, "lowFee", lowFee);
        e.putInt("feeWaitS", feeWaitS); e.putInt("maxClaims24h", maxClaims24h);
        put(e, "earlyClaimBelow", earlyClaimBelow); e.putInt("maxSessionsPerDay", maxSessionsPerDay);
        put(e, "probeEscrow", probeEscrow); put(e, "stopPct", stopPct);
        e.putInt("maxTokens", maxTokens); e.putInt("maxDuration", maxDuration);
        e.putInt("sessionTimeoutS", sessionTimeoutS); e.putInt("refundPollS", refundPollS);
        e.putInt("refundBatch", refundBatch);
        put(e, "trackMinRate", trackMinRate); put(e, "trackBadRate", trackBadRate);
        e.putString("ownMiners", ownMiners); e.putString("preferMiners", preferMiners);
        e.putBoolean("notifications", notifications);
        e.putBoolean("notifySettles", notifySettles); e.putBoolean("notifyRefills", notifyRefills);
        e.putBoolean("notifyRefunds", notifyRefunds); e.putBoolean("notifyErrors", notifyErrors);
        e.apply();
    }

    private static void put(SharedPreferences.Editor e, String k, double v) {
        e.putString(k, BigDecimal.valueOf(v).setScale(6, RoundingMode.HALF_UP).stripTrailingZeros().toPlainString());
    }

    public List<String> models() {
        List<String> out = new ArrayList<>();
        for (String s : modelRank.split("[\\s,]+"))
            if (!s.trim().isEmpty()) out.add(s.trim().toLowerCase());
        return out;
    }

    public List<String> ownMinersList() {
        List<String> out = new ArrayList<>();
        for (String s : ownMiners.split("[\\s,]+")) if (s.trim().length() == 48) out.add(s.trim());
        return out;
    }
}
