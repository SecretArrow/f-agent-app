package network.flop.agent.service;

import android.app.Notification;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Binder;
import android.os.IBinder;
import android.os.PowerManager;

import androidx.annotation.Nullable;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import network.flop.agent.agent.AgentLoop;
import network.flop.agent.agent.AgentState;
import network.flop.agent.agent.Config;
import network.flop.agent.chain.ChainApi;
import network.flop.agent.ui.MainActivity;
import network.flop.agent.wallet.WalletStore;

/**
 * Foreground service hosting the agent loop with realtime status notifications
 * and an in-memory log ring buffer the UI tails live. Survives app switch and
 * (with battery optimization exemption) device idle via a partial wake lock.
 */
public final class AgentService extends Service implements AgentLoop.Events {
    public static final String ACTION_START = "network.flop.agent.START";
    public static final String ACTION_STOP = "network.flop.agent.STOP";
    public static final int NOTIF_ID = 1001;

    public static final List<String> LOG = new ArrayList<String>(2048) {
        @Override public boolean add(String s) {
            SimpleDateFormat f = new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US);
            String line = f.format(new Date()) + " " + s;
            if (size() >= 2000) removeRange(0, 500);
            return super.add(line);
        }
    };

    public volatile AgentLoop loop;
    private PowerManager.WakeLock wakelock;
    private final IBinder binder = new LocalBinder();

    public class LocalBinder extends Binder {
        public AgentService service() { return AgentService.this; }
    }

    public static void setWantedRunning(Context ctx, boolean running) {
        ctx.getSharedPreferences("flop_pref", Context.MODE_PRIVATE).edit()
                .putBoolean("run_on_start", running).apply();
    }

    public static boolean wantedRunning(Context ctx) {
        return ctx.getSharedPreferences("flop_pref", Context.MODE_PRIVATE).getBoolean("run_on_start", false);
    }

    @Override public void onCreate() {
        super.onCreate();
        Notifier.createChannels(this);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            if (loop != null) loop.stop();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }
        startForeground(NOTIF_ID, Notifier.status(this, "Flop App", "starting…", true));
        if (loop == null || !loop.running.get()) {
            Config cfg = Config.load(this);
            WalletStore wallet = new WalletStore(this);
            SharedPreferences prefs = getSharedPreferences("flop_pref", MODE_PRIVATE);
            String pass = prefs.getString("wallet_pass", null);
            if (pass != null) wallet.unlock(pass);
            loop = new AgentLoop(this, cfg, wallet, this);
            loop.start();
            setWantedRunning(this, true);
            acquireWakelock();
        }
        return START_STICKY;
    }

    void acquireWakelock() {
        PowerManager pm = getSystemService(PowerManager.class);
        if (wakelock == null) {
            wakelock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "flop:agent-loop");
            wakelock.setReferenceCounted(false);
            wakelock.acquire();
        }
    }

    @Override public void onDestroy() {
        if (loop != null) loop.stop();
        if (wakelock != null) wakelock.release();
        super.onDestroy();
    }

    @Nullable @Override public IBinder onBind(Intent intent) { return binder; }

    // ---- AgentLoop.Events ----

    @Override public void onLog(String line) {
        synchronized (LOG) {
            LOG.add(line);
        }
        android.util.Log.d("FlopAgent", line);
    }

    @Override public void onStatsChanged() {
        notifyUi();
    }

    @Override public void onSessionEvent(String kind, String detail) {
        Config cfg = loop != null ? loop.cfg : Config.load(this);
        if (!cfg.notifications) return;
        boolean notify = ("settled".equals(kind) || "settled-late".equals(kind)) && cfg.notifySettles
                || ("refill".equals(kind) || "faucet".equals(kind)) && cfg.notifyRefills
                || kind.startsWith("refund") && cfg.notifyRefunds
                || ("failed".equals(kind) || "pause".equals(kind)) && cfg.notifyErrors;
        if (notify) Notifier.event(this, kind, detail);
    }

    @Override public void onStatusChanged() {
        notifyUi();
    }

    private void notifyUi() {
        if (loop == null) return;
        AgentState st = loop.state;
        String phase = loop.loopPhase;
        String detail = loop.loopDetail;
        String free = loop.lastFree >= 0 ? String.format(Locale.US, "%.2f FLOP", loop.lastFree) : "…";
        String title;
        switch (phase) {
            case "spending": title = String.format(Locale.US, "Running · %s · %d session(s)", free, loop.sessionsRunning); break;
            case "paused-refill": title = "Paused · waiting for refill · " + free; break;
            case "waiting-fees": title = "Waiting for low fees · " + detail; break;
            case "waiting-miner": title = "Looking for a ready miner · " + free; break;
            case "refunding": title = "Recovering escrow · " + free; break;
            case "stopped": title = "Agent stopped"; break;
            case "error": title = "Agent error: " + detail; break;
            default: title = "Starting…";
        }
        String text = String.format(Locale.US, "%s · refund queue %d · refills 24h %d/%d · spent %.2f",
                phase, st.pending.size(), st.claims.size(), loop.cfg.maxClaims24h, st.spent);
        Notification n = Notifier.status(this, title, text, !phase.equals("stopped") && !phase.equals("error"));
        try {
            startForeground(NOTIF_ID, n);
        } catch (Exception ignore) {
        }
        Intent ui = new Intent("network.flop.agent.UI_UPDATE").setPackage(getPackageName());
        sendBroadcast(ui);
    }
}
