package network.flop.agent.ui;

import android.Manifest;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import network.flop.agent.agent.AgentLoop;
import network.flop.agent.agent.AgentState;
import network.flop.agent.agent.Config;
import network.flop.agent.chain.ChainApi;
import network.flop.agent.service.AgentService;
import network.flop.agent.wallet.WalletStore;

/** Single-activity app: bottom nav with Home / Wallet / Miners / Logs / Settings, all programmatic views. */
public final class MainActivity extends Activity {
    static final int ACCENT = 0xFF2962FF;
    static final int BG = 0xFF0E1116;
    static final int CARD = 0xFF171C24;
    static final int TXT = 0xFFE8EAED;
    static final int DIM = 0xFF9AA4B2;

    LinearLayout root, pageHost;
    TextView[] navLabels;
    View[] navViews;
    int page = 0;
    public AgentService svc;
    final BroadcastReceiver updater = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) { if (page == 0) renderHome(); }
    };

    @Override protected void onCreate(@Nullable Bundle b) {
        super.onCreate(b);
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        pageHost = new LinearLayout(this);
        pageHost.setOrientation(LinearLayout.VERTICAL);
        root.addView(pageHost, new LinearLayout.LayoutParams(-1, 0, 1f));
        buildNav();
        setContentView(root);
        Intent svc = new Intent(this, AgentService.class);
        bindService(svc, connection, Context.BIND_AUTO_CREATE);
        registerReceiver(updater, new IntentFilter("network.flop.agent.UI_UPDATE"), Context.RECEIVER_NOT_EXPORTED);
        Intent start = new Intent(this, AgentService.class);
        start.setAction(AgentService.ACTION_START);
        startForegroundService(start);
        show(0);
    }

    final android.content.ServiceConnection connection = new android.content.ServiceConnection() {
        @Override public void onServiceConnected(android.content.ComponentName name, android.os.IBinder service) {
            svc = ((AgentService.LocalBinder) service).service();
            runOnUiThread(() -> show(page));
        }

        @Override public void onServiceDisconnected(android.content.ComponentName name) { svc = null; }
    };

    @Override protected void onDestroy() {
        unregisterReceiver(updater);
        unbindService(connection);
        super.onDestroy();
    };

    void buildNav() {
        String[] labels = {"Home", "Wallet", "Miners", "Logs", "Settings"};
        int[] icons = {0x1F3E0, 0x1F5BC, 0x26CF, 0x1F4DC, 0x2699};
        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setBackgroundColor(CARD);
        navViews = new View[labels.length];
        navLabels = new TextView[labels.length];
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.VERTICAL);
            item.setGravity(Gravity.CENTER);
            item.setPadding(0, dip(10), 0, dip(10));
            TextView icon = new TextView(this);
            icon.setText(String.valueOf((char) icons[i]) + " ");
            icon.setTextSize(20);
            icon.setGravity(Gravity.CENTER);
            TextView label = new TextView(this);
            label.setText(labels[i]);
            label.setTextSize(11);
            label.setGravity(Gravity.CENTER);
            navLabels[i] = label;
            item.addView(icon);
            item.addView(label);
            item.setOnClickListener(v -> show(idx));
            nav.addView(item, new LinearLayout.LayoutParams(0, -2, 1f));
            navViews[i] = item;
        }
        root.addView(nav, new LinearLayout.LayoutParams(-1, dip(56)));
    }

    void show(int which) {
        page = which;
        for (int i = 0; i < navLabels.length; i++) navLabels[i].setTextColor(i == which ? ACCENT : DIM);
        pageHost.removeAllViews();
        if (which == 0) renderHome();
        else if (which == 1) renderWallet();
        else if (which == 2) renderMiners();
        else if (which == 3) renderLogs();
        else renderSettings();
    }

    int dip(int d) { return Math.round(d * getResources().getDisplayMetrics().density); }

    // ---------- widgets ----------

    ScrollView scroll(View content) {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.addView(content);
        return sv;
    }

    LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dip(14), dip(14), dip(14), dip(24));
        return l;
    }

    TextView title(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(22);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(TXT);
        t.setPadding(0, dip(6), 0, dip(10));
        return t;
    }

    TextView text(String s, int color, float size) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setPadding(0, dip(3), 0, dip(3));
        return t;
    }

    LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD);
        g.setCornerRadius(dip(14));
        c.setBackground(g);
        c.setPadding(dip(16), dip(14), dip(16), dip(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dip(12);
        c.setLayoutParams(lp);
        return c;
    }

    Button button(String label, int bg, View.OnClickListener onClick) {
        Button b = new Button(this, null, 0, android.R.style.Widget_Material_Button_Borderless);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTextColor(Color.WHITE);
        GradientDrawable g = new GradientDrawable();
        g.setColor(bg);
        g.setCornerRadius(dip(12));
        b.setBackground(g);
        b.setPadding(dip(16), dip(10), dip(16), dip(10));
        b.setOnClickListener(onClick);
        return b;
    }

    EditText edit(String hint, boolean password, String initial) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setTextColor(TXT);
        e.setHintTextColor(DIM);
        e.setTextSize(14);
        if (password) e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if (initial != null) e.setText(initial);
        return e;
    }

    void toast(String s) { runOnUiThread(() -> Toast.makeText(this, s, Toast.LENGTH_LONG).show()); }

    // ---------- HOME ----------

    void renderHome() {
        LinearLayout c = column();
        c.addView(title("Flop App"));
        AgentLoop loop = svc != null ? svc.loop : null;
        WalletStore wallet = new WalletStore(this);

        // balance card
        LinearLayout bal = card();
        String addr = wallet.address();
        bal.addView(text(addr == null ? "no wallet — open the Wallet tab" : addr, DIM, 12));
        bal.addView(text(loop == null || loop.lastFree < 0 ? "…" : String.format(Locale.US, "%.4f FLOP", loop.lastFree), TXT, 28));
        bal.addView(text("Agent Vouchers (settled escrow 1:1): check Voucher list below", DIM, 12));
        bal.setOnClickListener(v -> {
            if (addr != null) {
                android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                cm.setPrimaryClip(android.content.ClipData.newPlainText("address", addr));
                toast("Address copied");
            }
        });
        c.addView(bal);

        // start/stop
        boolean running = loop != null && loop.running.get();
        LinearLayout ctl = new LinearLayout(this);
        ctl.setOrientation(LinearLayout.HORIZONTAL);
        Button main = button(running ? "Stop agent" : "Start agent", running ? 0xFFC62828 : ACCENT, v -> {
            Intent i = new Intent(this, AgentService.class);
            if (running) {
                i.setAction(AgentService.ACTION_STOP);
                AgentService.setWantedRunning(this, false);
            } else {
                i.setAction(AgentService.ACTION_START);
                AgentService.setWantedRunning(this, true);
            }
            startService(i);
            show(0);
        });
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, -2, 1f);
        blp.rightMargin = dip(8);
        main.setLayoutParams(blp);
        ctl.addView(main);
        Button claim = button("Claim faucet", 0xFF00897B, v -> {
            if (loop != null && loop.chain != null)
                loop.manualClaim().thenAccept(this::toast);
            else toast("Agent not running");
        });
        claim.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        ctl.addView(claim);
        c.addView(ctl);

        // status
        if (loop != null) {
            LinearLayout st = card();
            String phase = loop.loopPhase;
            st.addView(text("Status", DIM, 11));
            st.addView(text(phase + (loop.loopDetail.isEmpty() ? "" : " — " + loop.loopDetail), TXT, 16));
            st.addView(text(String.format(Locale.US, "fee %.1fx · sessions running %d · sessions today %d · refills 24h %d/%d · refund queue %d",
                    loop.lastFeeMult < 0 ? 0 : loop.lastFeeMult, loop.sessionsRunning,
                    loop.state.count, loop.state.claims.size(), loop.cfg.maxClaims24h, loop.state.pending.size()), DIM, 12));
            c.addView(st);
        }

        // stats grid
        AgentState s = loop != null ? loop.state : new AgentState();
        long settled = 0, failed = 0;
        for (AgentState.MinerStat m : s.stats) { settled += m.ok; failed += m.fail; }
        LinearLayout st2 = card();
        st2.addView(text("Statistics", DIM, 11));
        st2.addView(text(String.format(Locale.US, "spent %.2f FLOP · since refill %.2f · settled %d · failed %d · success %d%%",
                s.spent, s.spentSinceClaim, settled, failed,
                settled + failed == 0 ? 0 : Math.round(100.0 * settled / (settled + failed))), TXT, 15));
        st2.addView(text("vouchers = settled escrow (1:1); refill = max(10, 2× settled spend)", DIM, 11));
        c.addView(st2);

        // refund queue
        LinearLayout rq = card();
        rq.addView(text("Refund queue (" + s.pending.size() + ")", DIM, 11));
        if (s.pending.isEmpty()) rq.addView(text("empty", DIM, 12));
        for (int i = 0; i < Math.min(s.pending.size(), 12); i++) {
            String id = s.pending.get(i);
            String esc = "";
            for (AgentState.PendingMeta m : s.pendingMeta) if (m.id.equals(id))
                esc = String.format(Locale.US, "%.2f FLOP — %s", m.escrow, m.miner.substring(0, Math.min(10, m.miner.length())) + "…");
            rq.addView(text(id.substring(0, 18) + "… " + esc, TXT, 12));
        }
        EditText rid = edit("0x… channel id to recover", false, null);
        rq.addView(rid);
        LinearLayout rqBtns = new LinearLayout(this);
        rqBtns.setOrientation(LinearLayout.HORIZONTAL);
        Button doRecover = button("Recover channel", 0xFF455A64, v -> {
            if (loop != null && loop.signer != null) loop.manualRefund(rid.getText().toString().trim()).thenAccept(this::toast);
            else toast("Agent not running");
        });
        doRecover.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        rqBtns.addView(doRecover);
        Button scan = button("Scan for open channels", 0xFF455A64, v -> {
            if (loop != null && loop.chain != null) {
                loop.chain.findMyChannels(1, loop.me).thenAccept(ids -> runOnUiThread(() ->
                        toast(ids.size() + " open channel(s) found by full scan")));
            } else toast("Agent not running");
        });
        scan.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(0, -2, 1f);
        slp.leftMargin = dip(8);
        scan.setLayoutParams(slp);
        rqBtns.addView(scan);
        rq.addView(rqBtns);
        c.addView(rq);

        // transfer (flop-send port)
        LinearLayout tr = card();
        tr.addView(text("Transfer FLOP", DIM, 11));
        EditText to = edit("to address (ss58)", false, null);
        EditText keep = edit("keep FLOP reserve (e.g. 1)", false, "1");
        tr.addView(to);
        tr.addView(keep);
        tr.addView(button("Send (keepAlive)", ACCENT, v -> {
            if (loop != null && loop.signer != null && to.length() > 0)
                loop.transfer(to.getText().toString().trim(), Double.parseDouble(keep.getText().toString().trim())).thenAccept(this::toast);
            else toast("Agent not running");
        }));
        c.addView(tr);

        pageHost.addView(scroll(c));
    }

    // ---------- WALLET ----------

    void renderWallet() {
        LinearLayout c = column();
        c.addView(title("Wallet"));
        WalletStore wallet = new WalletStore(this);
        if (!wallet.exists()) {
            c.addView(text("No wallet yet. Import your dedicated agent wallet (Polkadot.js keystore JSON, mnemonic or raw seed) or create a fresh one.", DIM, 13));
            LinearLayout imp = card();
            imp.addView(text("Import keystore file", DIM, 11));
            Button pick = button("Pick keystore JSON…", ACCENT, v -> pickFile(1));
            imp.addView(pick);
            EditText passF = edit("keystore password", true, null);
            imp.addView(passF);
            imp.addView(button("Import with password", ACCENT, v -> {
                tryImportFile(passF.getText().toString());
            });
            c.addView(imp);

            LinearLayout impPaste = card();
            impPaste.addView(text("…or paste keystore JSON", DIM, 11));
            EditText json = edit('{"encoded": …}', false, null);
            json.setMinLines(4);
            EditText passP = edit("keystore password", true, null);
            impPaste.addView(json);
            impPaste.addView(passP);
            impPaste.addView(button("Import pasted keystore", ACCENT, v -> {
                try {
                    String addr = wallet.importKeystore(json.getText().toString().trim(), passP.getText().toString());
                    savePass(passP.getText().toString());
                    toast("Imported " + addr);
                    show(1);
                } catch (Exception e) { toast("Import failed: " + e.getMessage()); }
            }));
            c.addView(impPaste);

            LinearLayout impMne = card();
            impMne.addView(text("…or import mnemonic / seed", DIM, 11));
            EditText mne = edit("12 or 24 words (mnemonic)", false, null);
            EditText seedHex = edit("or 32-byte hex seed (0x…)", false, null);
            EditText newPass = edit("new app password (encrypts wallet)", true, null);
            impMne.addView(mne);
            impMne.addView(seedHex);
            impMne.addView(newPass);
            impMne.addView(button("Import mnemonic / seed", ACCENT, v -> {
                try {
                    String addr;
                    if (mne.length() > 0) addr = wallet.importMnemonic(mne.getText().toString().trim(), "", newPass.getText().toString());
                    else addr = wallet.importSeedHex(seedHex.getText().toString().trim(), newPass.getText().toString());
                    savePass(newPass.getText().toString());
                    toast("Imported " + addr);
                    show(1);
                } catch (Exception e) { toast("Import failed: " + e.getMessage()); }
            }));
            c.addView(impMne);

            LinearLayout cr = card();
            cr.addView(text("Create new wallet", DIM, 11));
            EditText cp = edit("new app password", true, null);
            cr.addView(cp);
            cr.addView(button("Create", 0xFF00897B, v -> {
                try {
                    String[] res = wallet.create(cp.getText().toString());
                    savePass(cp.getText().toString());
                    new android.app.AlertDialog.Builder(this)
                            .setTitle("Save your mnemonic")
                            .setMessage(res[0] + "\n\nAddress: " + res[1] + "\n\nAnyone with these words controls the wallet. Copy them now; they are not shown again.")
                            .setPositiveButton("I saved them", (d, w) -> show(1))
                            .show();
                } catch (Exception e) { toast("Create failed: " + e.getMessage()); }
            }));
            c.addView(cr);
        } else {
            LinearLayout info = card();
            info.addView(text("Address (tap to copy)", DIM, 11));
            info.addView(text(wallet.address(), TXT, 15));
            info.setOnClickListener(v -> {
                android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                cm.setPrimaryClip(android.content.ClipData.newPlainText("address", wallet.address()));
                toast("Address copied");
            });
            c.addView(info);

            LinearLayout exp = card();
            exp.addView(text("Export", DIM, 11));
            exp.addView(button("Export keystore JSON (file)", ACCENT, v -> exportKeystore()));
            EditText pass = edit("app password to unlock", true, null);
            exp.addView(pass);
            exp.addView(button("Copy keystore JSON", ACCENT, v -> {
                try {
                    String json = wallet.exportKeystore(pass.getText().toString());
                    android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("keystore", json));
                    toast("Keystore copied to clipboard");
                } catch (Exception e) { toast("Wrong password: " + e.getMessage()); }
            }));
            exp.addView(button("Copy raw seed (0x…)", 0xFFC62828, v -> {
                try {
                    byte[] seed = wallet.seedFromPassword(pass.getText().toString());
                    android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("seed", network.flop.agent.crypto.Hex.toHex0x(seed)));
                    toast("Seed copied — handle with care");
                } catch (Exception e) { toast("Wrong password: " + e.getMessage()); }
            }));
            c.addView(exp);

            LinearLayout del = card();
            del.addView(text("Danger zone", DIM, 11));
            del.addView(button("Remove wallet from this device", 0xFFC62828, v ->
                    new android.app.AlertDialog.Builder(this)
                            .setTitle("Remove wallet?")
                            .setMessage("The encrypted keystore on this device is deleted. Make sure you have a backup.")
                            .setPositiveButton("Remove", (d, w) -> { wallet.delete(); show(1); })
                            .setNegativeButton("Cancel", null)
                            .show()));
            c.addView(del);
        }
        pageHost.addView(scroll(c));
    }

    Uri pendingFile;
    void pickFile(int code) {
        try {
            Intent i = new Intent(Intent.ACTION_GET_CONTENT);
            i.setType("*/*");
            startActivityForResult(Intent.createChooser(i, "Pick keystore JSON"), code);
        } catch (Exception e) { toast("No file picker available"); }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == 1 && resultCode == RESULT_OK && data != null) {
            pendingFile = data.getData();
            toast("File picked — enter password and press Import again");
        }
    }

    void tryImportFile(String password) {
        if (pendingFile == null) { toast("Pick a keystore file first"); return; }
        try (InputStream in = getContentResolver().openInputStream(pendingFile);
             BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            WalletStore wallet = new WalletStore(this);
            String addr = wallet.importKeystore(sb.toString(), password);
            savePass(password);
            toast("Imported " + addr);
            show(1);
        } catch (Exception e) { toast("Import failed: " + e.getMessage()); }
    }

    void exportKeystore() {
        try {
            WalletStore wallet = new WalletStore(this);
            String json = wallet.exportKeystore(readPass());
            String name = "flop-agent-" + (wallet.address() == null ? "wallet" : wallet.address().substring(0, 8)) + ".json";
            java.io.File out = new java.io.File(getExternalFilesDir(null), name);
            java.io.FileOutputStream fos = new java.io.FileOutputStream(out);
            fos.write(json.getBytes(StandardCharsets.UTF_8));
            fos.close();
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("application/json");
            send.putExtra(Intent.EXTRA_STREAM, Uri.fromFile(out));
            startActivity(Intent.createChooser(send, "Export " + name));
            toast("Saved to " + out.getPath());
        } catch (Exception e) { toast("Export failed: " + e.getMessage()); }
    }

    void savePass(String pass) {
        getSharedPreferences("flop_pref", MODE_PRIVATE).edit().putString("wallet_pass", pass).apply();
    }

    String readPass() {
        return getSharedPreferences("flop_pref", MODE_PRIVATE).getString("wallet_pass", "");
    }

    // ---------- MINERS ----------

    void renderMiners() {
        LinearLayout c = column();
        c.addView(title("Miner track record"));
        AgentState s = svc != null && svc.loop != null ? svc.loop.state : new AgentState();
        List<AgentState.MinerStat> rows = new ArrayList<>(s.stats);
        rows.sort((a, b) -> Long.compare(b.ok, a.ok) != 0 ? Long.compare(b.ok, a.ok) : Long.compare(a.fail, b.fail));
        LinearLayout list = card();
        list.addView(text(String.format(Locale.US, "%-12s %-8s %-6s %-6s %s", "miner", "ok", "fail", "rate", "status"), DIM, 11));
        if (rows.isEmpty()) list.addView(text("no sessions yet", DIM, 12));
        for (AgentState.MinerStat m : rows) {
            String status = (m.proven() ? "proven " : "") + (svc != null && svc.loop != null && svc.loop.state.cooling(m.miner, svc.loop.cfg) ? "cooling" : "");
            list.addView(text(String.format(Locale.US, "%-12s %-8d %-6d %-6.2f %s %s",
                    m.miner.substring(0, Math.min(12, m.miner.length())) + "…", m.ok, m.fail, m.rate(), m.lastModel, status), TXT, 12));
        }
        c.addView(list);
        c.addView(button("Reset failure counters", 0xFF455A64, v -> {
            if (svc != null && svc.loop != null) { svc.loop.resetFails(); toast("Cleared"); show(2); }
        }));
        c.addView(button("Refresh tracker & offers", ACCENT, v -> {
            network.flop.agent.net.OffersClient.tracker(null).thenAccept(m -> runOnUiThread(() ->
                    toast("tracker: " + m.size() + " miners")));
        }));
        pageHost.addView(scroll(c));
    }

    // ---------- LOGS ----------

    void renderLogs() {
        LinearLayout c = column();
        c.addView(title("Live log"));
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        Button share = button("Share log", ACCENT, v -> {
            StringBuilder sb = new StringBuilder();
            synchronized (AgentService.LOG) { for (String l : AgentService.LOG) sb.append(l).append('\n'); }
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_TEXT, sb.toString());
            startActivity(Intent.createChooser(send, "Share Flop App log"));
        });
        share.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
        Button refresh = button("Refresh", 0xFF455A64, v -> show(3));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
        lp.leftMargin = dip(8);
        refresh.setLayoutParams(lp);
        bar.addView(share);
        bar.addView(refresh);
        c.addView(bar);
        LinearLayout box = card();
        synchronized (AgentService.LOG) {
            int from = Math.max(0, AgentService.LOG.size() - 400);
            for (int i = from; i < AgentService.LOG.size(); i++) box.addView(text(AgentService.LOG.get(i), TXT, 11));
            if (AgentService.LOG.isEmpty()) box.addView(text("(empty — start the agent)", DIM, 12));
        }
        ScrollView sv = scroll(box);
        sv.post(() -> sv.fullScroll(View.FOCUS_DOWN));
        c.addView(sv, new LinearLayout.LayoutParams(-1, 0, 1f));
        pageHost.addView(c);
    }

    // ---------- SETTINGS ----------

    static final String[][] FIELDS = {
            {"rpc", "RPC (wss://…)"}, {"rpcFallback", "RPC fallback"}, {"offersUrl", "Offers feed URL"},
            {"indexerUrl", "Offer indexer URL"}, {"trackerUrl", "Settle tracker URL"}, {"faucetEndpoint", "Faucet URL"},
            {"sessionVia", "Session via (auto/offer/force)"}, {"modelRank", "Model rank (comma list)"},
            {"parallel", "Parallel sessions"}, {"staggerS", "Stagger (s)"}, {"openHoldS", "Open hold (s)"},
            {"escrowMin", "Escrow floor min (FLOP)"}, {"escrowMax", "Escrow max (FLOP)"}, {"escrowFrac", "Escrow fraction"},
            {"reserve", "Reserve (FLOP)"}, {"floorMid", "Mid-fee floor"}, {"floorHigh", "High-fee floor"},
            {"maxFeeMult", "Max fee multiplier (x)"}, {"highFee", "High-fee threshold"}, {"lowFee", "Low-fee threshold"},
            {"feeWaitS", "Fee wait (s)"}, {"maxClaims24h", "Max claims / 24h"}, {"earlyClaimBelow", "Early claim below"},
            {"maxSessionsPerDay", "Max sessions / day"}, {"probeEscrow", "Probe escrow (0 = mode floor)"},
            {"stopPct", "Stop at % of high (0 = off)"}, {"maxTokens", "Max tokens"}, {"maxDuration", "Max duration (blocks)"},
            {"sessionTimeoutS", "Session timeout (s)"}, {"refundPollS", "Refund poll (s)"}, {"refundBatch", "Refund batch size"},
            {"trackMinRate", "Tracker min rate"}, {"trackBadRate", "Tracker bad rate"},
            {"ownMiners", "Own miners (never buy, ss58 list)"}, {"preferMiners", "Prefer miners (ss58@endpoint@model)"},
    };

    void renderSettings() {
        LinearLayout c = column();
        c.addView(title("Settings"));
        Config cfg = Config.load(this);
        final List<Object[]> editors = new ArrayList<>();
        LinearLayout box = card();
        for (String[] f : FIELDS) {
            box.addView(text(f[1], DIM, 11));
            boolean isNum = f[0].matches("parallel|staggerS|openHoldS|feeWaitS|maxClaims24h|maxSessionsPerDay|maxTokens|maxDuration|sessionTimeoutS|refundPollS|refundBatch");
            boolean isDec = f[0].matches("escrowMin|escrowMax|escrowFrac|reserve|floorMid|floorHigh|maxFeeMult|highFee|lowFee|earlyClaimBelow|probeEscrow|stopPct|trackMinRate|trackBadRate");
            String cur;
            try {
                java.lang.reflect.Field field = Config.class.getField(f[0]);
                Object v = field.get(cfg);
                cur = String.valueOf(v);
            } catch (Exception e) { cur = ""; }
            EditText e = edit("", false, cur);
            e.setTextSize(13);
            editors.add(new Object[]{f[0], e, isNum, isDec});
            box.addView(e);
        }
        c.addView(box);
        LinearLayout notif = card();
        notif.addView(text("Notifications", DIM, 11));
        String[][] ns = {{"notifications", "All notifications"}, {"notifySettles", "Settles"}, {"notifyRefills", "Refills"}, {"notifyRefunds", "Refunds"}, {"notifyErrors", "Errors"}};
        for (String[] n : ns) {
            android.widget.CheckBox cb = new android.widget.CheckBox(this);
            cb.setText(n[1]);
            cb.setTextColor(TXT);
            try {
                java.lang.reflect.Field field = Config.class.getField(n[0]);
                cb.setChecked(field.getBoolean(cfg));
            } catch (Exception ignore) {}
            cb.setOnCheckedChangeListener((v, checked) -> {
                getSharedPreferences("flop_config", MODE_PRIVATE).edit().putBoolean(n[0], checked).apply();
            });
            notif.addView(cb);
        }
        c.addView(notif);
        c.addView(button("Save settings", ACCENT, v -> {
            SharedPreferencesHolder h = new SharedPreferencesHolder(this);
            for (Object[] ed : editors) {
                String key = (String) ed[0];
                EditText e = (EditText) ed[1];
                String val = e.getText().toString().trim();
                if (val.isEmpty()) continue;
                if (Boolean.TRUE.equals(ed[2])) h.putInt(key, val);
                else if (Boolean.TRUE.equals(ed[3])) h.putDbl(key, val);
                else h.putStr(key, val);
            }
            toast("Settings saved — restart the agent to apply");
            show(4);
        }));
        c.addView(text("Defaults mirror flop-agent-toolkit v8 (flop.env). Changing escrow/fee rules changes real spending behavior — change only what you understand.", DIM, 11));
        pageHost.addView(scroll(c));
    }

    static final class SharedPreferencesHolder {
        final android.content.SharedPreferences p;
        SharedPreferencesHolder(Context ctx) { p = ctx.getSharedPreferences("flop_config", Context.MODE_PRIVATE); }

        void putInt(String k, String v) { try { p.edit().putInt(k, Integer.parseInt(v)).apply(); } catch (Exception ignore) {} }

        void putDbl(String k, String v) { try { p.edit().putString(k, v).apply(); } catch (Exception ignore) {} }

        void putStr(String k, String v) { p.edit().putString(k, v).apply(); }
    }
}
