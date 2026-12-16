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
import android.os.PowerManager;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import network.flop.agent.agent.AgentLoop;
import network.flop.agent.agent.AgentState;
import network.flop.agent.agent.Config;
import network.flop.agent.service.AgentService;
import network.flop.agent.wallet.WalletStore;
import network.flop.agent.wallet.WalletsJson;
import network.flop.agent.wallet.WalletsJsonStore;

/**
 * Single-activity app: bottom nav with Home / Wallet / Miners / Logs / Settings, all programmatic
 * views.
 *
 * <p>Feedback model: every action reports through the persistent inline status bar above the nav
 * (no toasts, no snackbars, no dialogs). File import/export goes through SAF document pickers
 * (ACTION_OPEN_DOCUMENT / ACTION_CREATE_DOCUMENT — no storage permissions needed).
 */
public final class MainActivity extends Activity {
  static final int ACCENT = 0xFF2962FF;
  static final int BG = 0xFF0E1116;
  static final int CARD = 0xFF171C24;
  static final int TXT = 0xFFE8EAED;
  static final int DIM = 0xFF9AA4B2;
  static final int OK = 0xFF43A047;
  static final int WARN = 0xFFFB8C00;
  static final int ERR = 0xFFE53935;

  static final int REQ_KEYSTORE_OPEN = 1;
  static final int REQ_WALLETS_OPEN = 2;
  static final int REQ_KEYSTORE_SAVE = 3;
  static final int REQ_WALLETS_SAVE = 4;

  LinearLayout root, pageHost;
  TextView statusBar;
  TextView[] navLabels;
  View[] navViews;
  int page = 0;
  public AgentService svc;

  String pendingMnemonic, pendingMnemonicAddress; // revealed once right after wallet creation
  boolean confirmRemove;
  Uri pendingKeystoreFile;
  int shownLimit = 30;
  String collectionFilter = "";
  LinearLayout rowsBox; // wallet-collection rows (rebuilt by renderCollectionRows)

  final Runnable resetConfirm =
      () -> {
        if (confirmRemove) {
          confirmRemove = false;
          if (page == 1) show(1);
        }
      };

  final BroadcastReceiver updater =
      new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
          if (page == 0) renderHome();
        }
      };

  @Override
  protected void onCreate(@Nullable Bundle b) {
    super.onCreate(b);
    root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setBackgroundColor(BG);
    pageHost = new LinearLayout(this);
    pageHost.setOrientation(LinearLayout.VERTICAL);
    root.addView(pageHost, new LinearLayout.LayoutParams(-1, 0, 1f));
    statusBar = new TextView(this);
    statusBar.setTag("view:status");
    statusBar.setTextSize(13);
    statusBar.setTextColor(TXT);
    statusBar.setPadding(dip(16), dip(10), dip(16), dip(10));
    statusBar.setMaxLines(3);
    statusBar.setBackgroundColor(0xFF202B38);
    root.addView(statusBar, new LinearLayout.LayoutParams(-1, -2));
    buildNav();
    setContentView(root);
    status("Ready — import or create a wallet in the Wallet tab, then start the agent.");
    Intent svc = new Intent(this, AgentService.class);
    bindService(svc, connection, Context.BIND_AUTO_CREATE);
    registerReceiver(
        updater, new IntentFilter("network.flop.agent.UI_UPDATE"), Context.RECEIVER_NOT_EXPORTED);
    Intent start = new Intent(this, AgentService.class);
    start.setAction(AgentService.ACTION_START);
    startForegroundService(start);
    show(0);
  }

  final android.content.ServiceConnection connection =
      new android.content.ServiceConnection() {
        @Override
        public void onServiceConnected(
            android.content.ComponentName name, android.os.IBinder service) {
          // Robolectric's bindService shadow may deliver a null binder — guard the cast
          if (service instanceof AgentService.LocalBinder)
            svc = ((AgentService.LocalBinder) service).service();
          runOnUiThread(() -> show(page));
        }

        @Override
        public void onServiceDisconnected(android.content.ComponentName name) {
          svc = null;
        }
      };

  @Override
  protected void onResume() {
    super.onResume();
    if (page == 4 || page == 0) show(page); // permission states may have changed in system settings
  }

  @Override
  protected void onDestroy() {
    unregisterReceiver(updater);
    unbindService(connection);
    super.onDestroy();
  }
  ;

  // ---------- inline status (replaces every toast/snackbar/dialog) ----------

  void status(String msg) {
    status(msg, 0xFF202B38);
  }

  void statusOk(String msg) {
    status(msg, 0xFF1B4222);
  }

  void statusErr(String msg) {
    status(msg, 0xFF5C1F1F);
  }

  void status(final String msg, final int bg) {
    runOnUiThread(
        () -> {
          statusBar.setText(msg);
          statusBar.setBackgroundColor(bg);
        });
  }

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

  int dip(int d) {
    return Math.round(d * getResources().getDisplayMetrics().density);
  }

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

  TextView label(String s) {
    TextView t = text(s, DIM, 11);
    t.setAllCaps(true);
    t.setPadding(0, dip(8), 0, dip(2));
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

  Button button(String tag, String label, int bg, View.OnClickListener onClick) {
    Button b = new Button(this, null, 0, android.R.style.Widget_Material_Button_Borderless);
    if (tag != null) b.setTag(tag);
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

  EditText edit(String tag, String hint, boolean password, String initial) {
    EditText e = new EditText(this);
    if (tag != null) e.setTag(tag);
    e.setHint(hint);
    e.setTextColor(TXT);
    e.setHintTextColor(DIM);
    e.setTextSize(14);
    if (password)
      e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
    if (initial != null) e.setText(initial);
    return e;
  }

  void copyToClipboard(String label, String value) {
    android.content.ClipboardManager cm =
        (android.content.ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
    cm.setPrimaryClip(android.content.ClipData.newPlainText(label, value));
    statusOk(label + " copied to clipboard");
  }

  // ---------- permissions (3-state, all feedback inline) ----------

  boolean notificationsGranted() {
    return Build.VERSION.SDK_INT < 33
        || ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            == PackageManager.PERMISSION_GRANTED;
  }

  boolean notifPermanentlyDenied() {
    return Build.VERSION.SDK_INT >= 33
        && !notificationsGranted()
        && !shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS);
  }

  boolean batteryIgnored() {
    PowerManager pm = getSystemService(PowerManager.class);
    return pm.isIgnoringBatteryOptimizations(getPackageName());
  }

  void requestNotifPermission() {
    if (Build.VERSION.SDK_INT < 33) {
      statusOk("Notifications are always allowed on this Android version");
      return;
    }
    if (notificationsGranted()) {
      statusOk("Notifications already allowed");
      return;
    }
    status(
        "Notifications alert you about settles, refills and errors while the app is in the background.");
    requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 100);
  }

  void openAppSettings() {
    try {
      startActivity(
          new Intent(
              Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
              Uri.parse("package:" + getPackageName())));
    } catch (Exception e) {
      statusErr("Could not open app settings");
    }
  }

  void requestBatteryExemption() {
    try {
      startActivity(
          new Intent(
              Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
              Uri.parse("package:" + getPackageName())));
    } catch (Exception e) {
      statusErr("Could not open battery settings — exempt the app manually in Settings › Battery");
    }
  }

  /**
   * Run a blocking manual action (java.util.concurrent.Future) off the UI thread and report inline.
   */
  void asyncStatus(String what, java.util.concurrent.Callable<String> task) {
    new Thread(
            () -> {
              try {
                status(task.call());
              } catch (Exception e) {
                statusErr(
                    what
                        + " failed: "
                        + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
              }
            },
            "flop-async-status")
        .start();
  }

  @Override
  public void onRequestPermissionsResult(
      int requestCode, String[] permissions, int[] grantResults) {
    super.onRequestPermissionsResult(requestCode, permissions, grantResults);
    if (requestCode != 100) return;
    if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
      statusOk("Notifications allowed — agent alerts will appear");
    } else if (notifPermanentlyDenied()) {
      statusErr("Notifications blocked — tap “Open settings” in Settings › Device to enable them");
    } else {
      status("Notifications stay off — you can allow them any time in Settings › Device");
    }
    if (page == 0 || page == 4) show(page);
  }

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
    bal.addView(
        text(
            loop == null || loop.lastFree < 0
                ? "…"
                : String.format(Locale.US, "%.4f FLOP", loop.lastFree),
            TXT,
            28));
    bal.addView(text("Agent Vouchers (settled escrow 1:1): check Voucher list below", DIM, 12));
    bal.setOnClickListener(
        v -> {
          if (addr != null) copyToClipboard("Address", addr);
        });
    c.addView(bal);

    // notification permission hint (only while missing)
    if (!notificationsGranted()) {
      LinearLayout np = card();
      np.addView(text("Agent alerts need notification permission", TXT, 14));
      np.addView(
          button(
              "btn:allow-notif",
              notificationsGranted() ? "Notifications allowed" : "Allow notifications",
              ACCENT,
              v -> requestNotifPermission()));
      c.addView(np);
    }

    // start/stop
    boolean running = loop != null && loop.running.get();
    LinearLayout ctl = new LinearLayout(this);
    ctl.setOrientation(LinearLayout.HORIZONTAL);
    Button main =
        button(
            null,
            running ? "Stop agent" : "Start agent",
            running ? 0xFFC62828 : ACCENT,
            v -> {
              Intent i = new Intent(this, AgentService.class);
              if (running) {
                i.setAction(AgentService.ACTION_STOP);
                AgentService.setWantedRunning(this, false);
                status("Agent stopped");
              } else {
                i.setAction(AgentService.ACTION_START);
                AgentService.setWantedRunning(this, true);
                status("Agent starting…");
              }
              startService(i);
              show(0);
            });
    LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, -2, 1f);
    blp.rightMargin = dip(8);
    main.setLayoutParams(blp);
    ctl.addView(main);
    Button claim =
        button(
            null,
            "Claim faucet",
            0xFF00897B,
            v -> {
              if (loop != null && loop.chain != null)
                asyncStatus("Faucet claim", () -> loop.manualClaim().get());
              else statusErr("Agent not running");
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
      st.addView(
          text(
              String.format(
                  Locale.US,
                  "fee %.1fx · sessions running %d · sessions today %d · refills 24h %d/%d · refund queue %d",
                  loop.lastFeeMult < 0 ? 0 : loop.lastFeeMult,
                  loop.sessionsRunning,
                  loop.state.count,
                  loop.state.claims.size(),
                  loop.cfg.maxClaims24h,
                  loop.state.pending.size()),
              DIM,
              12));
      c.addView(st);
    }

    // stats grid
    AgentState s = loop != null ? loop.state : new AgentState();
    long settled = 0, failed = 0;
    for (AgentState.MinerStat m : s.stats) {
      settled += m.ok;
      failed += m.fail;
    }
    LinearLayout st2 = card();
    st2.addView(text("Statistics", DIM, 11));
    st2.addView(
        text(
            String.format(
                Locale.US,
                "spent %.2f FLOP · since refill %.2f · settled %d · failed %d · success %d%%",
                s.spent,
                s.spentSinceClaim,
                settled,
                failed,
                settled + failed == 0 ? 0 : Math.round(100.0 * settled / (settled + failed))),
            TXT,
            15));
    st2.addView(
        text("vouchers = settled escrow (1:1); refill = max(10, 2× settled spend)", DIM, 11));
    c.addView(st2);

    // refund queue
    LinearLayout rq = card();
    rq.addView(text("Refund queue (" + s.pending.size() + ")", DIM, 11));
    if (s.pending.isEmpty()) rq.addView(text("empty", DIM, 12));
    for (int i = 0; i < Math.min(s.pending.size(), 12); i++) {
      String id = s.pending.get(i);
      String esc = "";
      for (AgentState.PendingMeta m : s.pendingMeta)
        if (m.id.equals(id))
          esc =
              String.format(
                  Locale.US,
                  "%.2f FLOP — %s",
                  m.escrow,
                  m.miner.substring(0, Math.min(10, m.miner.length())) + "…");
      rq.addView(text(id.substring(0, 18) + "… " + esc, TXT, 12));
    }
    EditText rid = edit(null, "0x… channel id to recover", false, null);
    rq.addView(rid);
    LinearLayout rqBtns = new LinearLayout(this);
    rqBtns.setOrientation(LinearLayout.HORIZONTAL);
    Button doRecover =
        button(
            null,
            "Recover channel",
            0xFF455A64,
            v -> {
              if (loop != null && loop.signer != null)
                asyncStatus(
                    "Refund", () -> loop.manualRefund(rid.getText().toString().trim()).get());
              else statusErr("Agent not running");
            });
    doRecover.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
    rqBtns.addView(doRecover);
    Button scan =
        button(
            null,
            "Scan for open channels",
            0xFF455A64,
            v -> {
              if (loop != null && loop.chain != null) {
                loop.chain
                    .findMyChannels(1, loop.me)
                    .thenAccept(ids -> status(ids.size() + " open channel(s) found by full scan"));
              } else statusErr("Agent not running");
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
    EditText to = edit(null, "to address (ss58)", false, null);
    EditText keep = edit(null, "keep FLOP reserve (e.g. 1)", false, "1");
    tr.addView(to);
    tr.addView(keep);
    tr.addView(
        button(
            null,
            "Send (keepAlive)",
            ACCENT,
            v -> {
              if (loop != null && loop.signer != null && to.length() > 0)
                asyncStatus(
                    "Transfer",
                    () ->
                        loop.transfer(
                                to.getText().toString().trim(),
                                Double.parseDouble(keep.getText().toString().trim()))
                            .get());
              else statusErr("Agent not running");
            }));
    c.addView(tr);

    pageHost.addView(scroll(c));
  }

  // ---------- WALLET ----------

  void renderWallet() {
    LinearLayout c = column();
    c.addView(title("Wallet"));
    WalletStore wallet = new WalletStore(this);

    // freshly created mnemonic — shown once, inline (no dialog)
    if (pendingMnemonic != null) {
      LinearLayout rev = card();
      GradientDrawable g = new GradientDrawable();
      g.setColor(0xFF123A18);
      g.setCornerRadius(dip(14));
      g.setStroke(dip(1), OK);
      rev.setBackground(g);
      rev.addView(text("Save your mnemonic now — it is shown only once", WARN, 13));
      TextView mne = text(pendingMnemonic, TXT, 16);
      mne.setTag("view:mnemonic");
      mne.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
      mne.setPadding(0, dip(8), 0, dip(8));
      rev.addView(mne);
      rev.addView(text("Address: " + pendingMnemonicAddress, DIM, 12));
      rev.addView(
          text(
              "Anyone with these words controls the wallet. Copy them before continuing.",
              DIM,
              11));
      LinearLayout rb = new LinearLayout(this);
      rb.setOrientation(LinearLayout.HORIZONTAL);
      Button copy =
          button(null, "Copy words", 0xFF455A64, v -> copyToClipboard("Mnemonic", pendingMnemonic));
      copy.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
      rb.addView(copy);
      Button saved =
          button(
              "btn:mnemonic-saved",
              "I saved them",
              OK,
              v -> {
                pendingMnemonic = null;
                pendingMnemonicAddress = null;
                statusOk("Wallet ready — you can start the agent on the Home tab");
                show(1);
              });
      LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(0, -2, 1f);
      slp.leftMargin = dip(8);
      saved.setLayoutParams(slp);
      rb.addView(saved);
      rev.addView(rb);
      c.addView(rev);
    }

    if (!wallet.exists()) {
      c.addView(
          text(
              "No wallet yet. Import your dedicated agent wallet (Polkadot.js keystore JSON, mnemonic or raw seed) or create a fresh one.",
              DIM,
              13));

      LinearLayout imp = card();
      imp.addView(label("Import keystore file"));
      Button pick =
          button("btn:pick-keystore", "Pick keystore JSON…", ACCENT, v -> openKeystorePicker());
      imp.addView(pick);
      EditText passF =
          edit(
              "edit:keystore-pass",
              pendingKeystoreFile == null ? "keystore password" : "keystore password (file picked)",
              true,
              null);
      imp.addView(passF);
      imp.addView(
          button(
              "btn:import-keystore-file",
              "Import with password",
              ACCENT,
              v -> tryImportFile(passF.getText().toString())));
      c.addView(imp);

      LinearLayout impPaste = card();
      impPaste.addView(label("…or paste keystore JSON"));
      EditText json = edit(null, "{\"encoded\": …}", false, null);
      json.setMinLines(4);
      EditText passP = edit(null, "keystore password", true, null);
      impPaste.addView(json);
      impPaste.addView(passP);
      impPaste.addView(
          button(
              null,
              "Import pasted keystore",
              ACCENT,
              v -> {
                try {
                  String addr =
                      wallet.importKeystore(
                          json.getText().toString().trim(), passP.getText().toString());
                  savePass(passP.getText().toString());
                  statusOk("Imported " + addr);
                  show(1);
                } catch (Exception e) {
                  statusErr("Import failed: " + e.getMessage());
                }
              }));
      c.addView(impPaste);

      LinearLayout impMne = card();
      impMne.addView(label("…or import mnemonic / seed (wallets.json style)"));
      EditText mne = edit("edit:mnemonic", "12 or 24 words (mnemonic)", false, null);
      EditText seedHex = edit("edit:seed", "or 32-byte hex seed (0x…)", false, null);
      EditText deriv =
          edit("edit:derivation", "derivation index — //n (empty = standalone)", false, null);
      EditText newPass = edit("edit:new-pass", "new app password (encrypts wallet)", true, null);
      impMne.addView(mne);
      impMne.addView(seedHex);
      impMne.addView(deriv);
      impMne.addView(newPass);
      impMne.addView(
          button(
              "btn:import-mnemonic",
              "Import mnemonic / seed",
              ACCENT,
              v -> {
                Integer d = parseDerivation(deriv.getText().toString().trim());
                if (d == null && deriv.length() > 0) {
                  statusErr("Derivation index must be a plain number (e.g. 50 for //50)");
                  return;
                }
                try {
                  String addr;
                  if (mne.length() > 0)
                    addr =
                        wallet.importMnemonic(
                            mne.getText().toString().trim(), "", newPass.getText().toString(), d);
                  else
                    addr =
                        wallet.importSeedHex(
                            seedHex.getText().toString().trim(), newPass.getText().toString(), d);
                  savePass(newPass.getText().toString());
                  statusOk("Imported " + addr + (d == null ? "" : " (//" + d + ")"));
                  show(1);
                } catch (Exception e) {
                  statusErr("Import failed: " + e.getMessage());
                }
              }));
      c.addView(impMne);

      LinearLayout cr = card();
      cr.addView(label("Create new wallet"));
      EditText cp = edit("edit:create-pass", "new app password", true, null);
      cr.addView(cp);
      cr.addView(
          button(
              "btn:create",
              "Create",
              0xFF00897B,
              v -> {
                try {
                  String[] res = wallet.create(cp.getText().toString());
                  savePass(cp.getText().toString());
                  pendingMnemonic = res[0];
                  pendingMnemonicAddress = res[1];
                  statusOk("Wallet created — save the mnemonic below");
                  show(1);
                } catch (Exception e) {
                  statusErr("Create failed: " + e.getMessage());
                }
              }));
      c.addView(cr);
    } else {
      LinearLayout info = card();
      info.addView(label("Active wallet — address (tap to copy)"));
      TextView addrView = text(wallet.address(), TXT, 15);
      addrView.setTag("view:wallet-address");
      addrView.setTypeface(Typeface.MONOSPACE);
      info.addView(addrView);
      if (wallet.derivation != null)
        info.addView(
            text("derivation: //" + wallet.derivation + " (master mnemonic + index)", ACCENT, 12));
      else info.addView(text("derivation: none (standalone seed)", DIM, 12));
      if (wallet.did != null) {
        TextView did = text(wallet.did, DIM, 11);
        did.setPadding(0, dip(4), 0, 0);
        info.addView(did);
        info.addView(text("DID address: " + wallet.didAddress, DIM, 11));
      }
      info.addView(
          text("source: " + (wallet.source == null ? "imported" : wallet.source), DIM, 11));
      info.setOnClickListener(v -> copyToClipboard("Address", wallet.address()));
      c.addView(info);

      LinearLayout exp = card();
      exp.addView(label("Export"));
      exp.addView(
          button(
              "btn:export-keystore",
              "Export keystore JSON (file)",
              ACCENT,
              v -> saveKeystorePicker()));
      EditText pass = edit("edit:export-pass", "app password to unlock", true, null);
      exp.addView(pass);
      exp.addView(
          button(
              null,
              "Copy keystore JSON",
              ACCENT,
              v -> {
                try {
                  String json = wallet.exportKeystore(pass.getText().toString());
                  copyToClipboard("Keystore", json);
                } catch (Exception e) {
                  statusErr("Wrong password: " + e.getMessage());
                }
              }));
      exp.addView(
          button(
              null,
              "Copy raw seed (0x…)",
              0xFFC62828,
              v -> {
                try {
                  byte[] seed = wallet.seedFromPassword(pass.getText().toString());
                  copyToClipboard("Seed", network.flop.agent.crypto.Hex.toHex0x(seed));
                  status("Seed copied — handle with care");
                } catch (Exception e) {
                  statusErr("Wrong password: " + e.getMessage());
                }
              }));
      boolean canExportWallets = wallet.toWalletsJsonEntry() != null;
      exp.addView(
          button(
              "btn:export-wallets-entry",
              "Export wallets.json entry (file)",
              ACCENT,
              v -> saveWalletsPicker()));
      if (!canExportWallets)
        exp.addView(
            text(
                "wallets.json export needs the mnemonic — this wallet was imported from a keystore only",
                DIM,
                11));
      c.addView(exp);

      LinearLayout del = card();
      del.addView(label("Danger zone"));
      Button rm =
          button(
              "btn:remove-wallet",
              confirmRemove ? "Tap again to confirm removal" : "Remove wallet from this device",
              confirmRemove ? ERR : 0xFFC62828,
              v -> {
                if (!confirmRemove) {
                  confirmRemove = true;
                  status("Tap “Remove” again to confirm — make sure you have a backup");
                  show(1);
                  statusBar.postDelayed(resetConfirm, 5000);
                } else {
                  confirmRemove = false;
                  wallet.delete();
                  statusOk("Wallet removed from this device");
                  show(1);
                }
              });
      del.addView(rm);
      c.addView(del);
    }

    // ---- wallets.json collection (flop-testnet) ----
    LinearLayout col = card();
    col.addView(label("Wallets.json collection (flop-testnet)"));
    col.addView(
        text(
            "Import the multi-wallet file used by the flop agent toolkit. Every entry's address is verified against its mnemonic before it is stored; activate any entry to run the agent with it.",
            DIM,
            12));
    EditText v1 =
        edit("edit:v1-key", "FLOP_SECRETS_KEY — only for legacy enc:v1 files", false, null);
    col.addView(v1);
    col.addView(
        button(
            "btn:import-collection",
            "Import wallets.json",
            ACCENT,
            v -> {
              new WalletsJsonStore(this).setV1MasterKeySpec(v1.getText().toString());
              openWalletsPicker();
            }));
    WalletsJsonStore store = new WalletsJsonStore(this);
    if (!store.isEmpty()) {
      WalletsJson.Entry active = store.active();
      col.addView(
          text(
              String.format(
                  Locale.US,
                  "%d wallet(s) — active #%s",
                  store.size(),
                  active == null ? "none yet" : String.valueOf(active.id)),
              TXT,
              13));
      LinearLayout ex = new LinearLayout(this);
      ex.setOrientation(LinearLayout.HORIZONTAL);
      Button exportCol =
          button("btn:export-collection", "Export wallets.json", ACCENT, v -> saveWalletsPicker());
      exportCol.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
      ex.addView(exportCol);
      Button dropCol =
          button(
              null,
              "Clear collection",
              0xFF455A64,
              v -> {
                store.clear();
                status("Collection removed from this device (the agent wallet stays)");
                show(1);
              });
      LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(0, -2, 1f);
      dlp.leftMargin = dip(8);
      dropCol.setLayoutParams(dlp);
      ex.addView(dropCol);
      col.addView(ex);
      EditText filter =
          edit("edit:collection-filter", "filter by id / address / derivation", false, null);
      filter.setText(collectionFilter);
      filter.addTextChangedListener(
          new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {}

            @Override
            public void onTextChanged(CharSequence s, int a, int b, int c) {}

            @Override
            public void afterTextChanged(Editable s) {
              collectionFilter = s.toString();
              if (rowsBox != null) renderCollectionRows(store);
            }
          });
      col.addView(filter);
      rowsBox = new LinearLayout(this);
      rowsBox.setOrientation(LinearLayout.VERTICAL);
      renderCollectionRows(store);
      col.addView(rowsBox);
    } else if (store.lastError != null) {
      col.addView(text("stored collection failed to load: " + store.lastError, ERR, 11));
    }
    c.addView(col);

    pageHost.addView(scroll(c));
  }

  static Integer parseDerivation(String s) {
    if (s == null || s.isEmpty()) return null;
    try {
      return Integer.parseInt(s.replace("/", "").trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  void renderCollectionRows(WalletsJsonStore store) {
    rowsBox.removeAllViews();
    List<WalletsJson.Entry> filtered = new ArrayList<>();
    String f = collectionFilter.trim().toLowerCase(Locale.US);
    for (WalletsJson.Entry e : store.entries) {
      if (f.isEmpty()
          || String.valueOf(e.id).equals(f)
          || e.address.toLowerCase(Locale.US).contains(f)
          || (e.derivation != null && String.valueOf(e.derivation).equals(f))
          || (e.did != null && e.did.toLowerCase(Locale.US).contains(f))) {
        filtered.add(e);
      }
    }
    int activeId = store.activeId();
    int shown = 0;
    for (WalletsJson.Entry e : filtered) {
      if (shown >= shownLimit) break;
      shown++;
      rowsBox.addView(collectionRow(e, e.id == activeId));
    }
    if (filtered.isEmpty())
      rowsBox.addView(text("no wallet matches “" + collectionFilter + "”", DIM, 12));
    if (shown < filtered.size()) {
      Button more =
          button(
              null,
              "Show more (" + (filtered.size() - shown) + " hidden)",
              0xFF455A64,
              v -> {
                shownLimit += 50;
                show(1);
              });
      rowsBox.addView(more);
    }
    if (filtered.size() > shownLimit)
      rowsBox.addView(
          text(
              "showing " + shown + " of " + filtered.size() + " — narrow with the filter",
              DIM,
              11));
  }

  View collectionRow(WalletsJson.Entry e, boolean isActive) {
    LinearLayout row = new LinearLayout(this);
    row.setOrientation(LinearLayout.VERTICAL);
    row.setTag("row:wallet-" + e.id);
    GradientDrawable g = new GradientDrawable();
    g.setColor(isActive ? 0xFF1D2A45 : 0xFF10151D);
    g.setCornerRadius(dip(10));
    if (isActive) g.setStroke(dip(2), ACCENT);
    row.setBackground(g);
    row.setPadding(dip(12), dip(8), dip(12), dip(8));
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
    lp.bottomMargin = dip(6);
    row.setLayoutParams(lp);

    int dotColor = DIM;
    if ("success".equals(e.faucetStatus)) dotColor = OK;
    else if ("pending".equals(e.faucetStatus)) dotColor = WARN;
    else if ("failed".equals(e.faucetStatus)) dotColor = ERR;

    LinearLayout top = new LinearLayout(this);
    top.setOrientation(LinearLayout.HORIZONTAL);
    top.setGravity(Gravity.CENTER_VERTICAL);
    TextView id = text("#" + e.id + (isActive ? " · ACTIVE" : ""), isActive ? ACCENT : TXT, 13);
    id.setTypeface(Typeface.DEFAULT_BOLD, Typeface.NORMAL);
    top.addView(id, new LinearLayout.LayoutParams(0, -2, 1f));
    TextView faucet =
        text(
            (e.faucetStatus == null ? "no faucet data" : "faucet " + e.faucetStatus), dotColor, 11);
    top.addView(faucet);
    row.addView(top);

    String derivation = e.derivation == null ? "standalone seed" : "master //" + e.derivation;
    row.addView(text(shortAddr(e.address) + " · " + derivation, TXT, 12));
    if (e.did != null)
      row.addView(text("DID " + e.did.substring(0, Math.min(24, e.did.length())) + "…", DIM, 10));
    if (!e.warnings.isEmpty()) row.addView(text(String.join("; ", e.warnings), WARN, 10));

    row.setOnClickListener(v -> activateFromCollection(e));
    return row;
  }

  String shortAddr(String a) {
    return a == null || a.length() <= 16
        ? a
        : a.substring(0, 10) + "…" + a.substring(a.length() - 6);
  }

  void activateFromCollection(WalletsJson.Entry e) {
    try {
      String pass = readPass();
      if (pass == null || pass.isEmpty()) {
        pass = network.flop.agent.wallet.WalletsCrypto.randomKeystorePassword();
        savePass(pass);
      }
      WalletStore wallet = new WalletStore(this);
      wallet.importMnemonic(e.mnemonicPlain, "", pass, e.derivation);
      new WalletsJsonStore(this).setActive(e.id);
      boolean running = svc != null && svc.loop != null && svc.loop.running.get();
      if (running) {
        startService(new Intent(this, AgentService.class).setAction(AgentService.ACTION_STOP));
        startService(new Intent(this, AgentService.class).setAction(AgentService.ACTION_START));
        statusOk(
            "Wallet #"
                + e.id
                + " active ("
                + shortAddr(e.address)
                + ") — agent restarting with it");
      } else {
        statusOk(
            "Wallet #"
                + e.id
                + " active ("
                + shortAddr(e.address)
                + ") — start the agent on the Home tab");
      }
      show(1);
    } catch (Exception ex) {
      statusErr("Activate failed: " + ex.getMessage());
    }
  }

  // ---------- SAF file flows ----------

  void openKeystorePicker() {
    try {
      Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
      i.addCategory(Intent.CATEGORY_OPENABLE);
      i.setType("*/*");
      i.putExtra(Intent.EXTRA_MIME_TYPES, new String[] {"application/json", "text/plain"});
      startActivityForResult(i, REQ_KEYSTORE_OPEN);
    } catch (Exception e) {
      statusErr("No document picker available");
    }
  }

  void openWalletsPicker() {
    try {
      Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
      i.addCategory(Intent.CATEGORY_OPENABLE);
      i.setType("*/*");
      i.putExtra(Intent.EXTRA_MIME_TYPES, new String[] {"application/json", "text/plain"});
      startActivityForResult(i, REQ_WALLETS_OPEN);
    } catch (Exception e) {
      statusErr("No document picker available");
    }
  }

  void saveKeystorePicker() {
    try {
      Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
      i.addCategory(Intent.CATEGORY_OPENABLE);
      i.setType("application/json");
      i.putExtra(Intent.EXTRA_TITLE, "flop-agent-wallet.json");
      startActivityForResult(i, REQ_KEYSTORE_SAVE);
    } catch (Exception e) {
      statusErr("No document picker available");
    }
  }

  void saveWalletsPicker() {
    try {
      Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
      i.addCategory(Intent.CATEGORY_OPENABLE);
      i.setType("application/json");
      i.putExtra(Intent.EXTRA_TITLE, "wallets.json");
      startActivityForResult(i, REQ_WALLETS_SAVE);
    } catch (Exception e) {
      statusErr("No document picker available");
    }
  }

  @Override
  protected void onActivityResult(int requestCode, int resultCode, Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
    Uri uri = data.getData();
    if (requestCode == REQ_KEYSTORE_OPEN) {
      pendingKeystoreFile = uri;
      status("Keystore file picked — type its password and press Import again");
      show(1);
    } else if (requestCode == REQ_WALLETS_OPEN) {
      importWalletsFile(uri);
    } else if (requestCode == REQ_KEYSTORE_SAVE) {
      exportKeystoreTo(uri);
    } else if (requestCode == REQ_WALLETS_SAVE) {
      exportWalletsTo(uri);
    }
  }

  void tryImportFile(String password) {
    if (pendingKeystoreFile == null) {
      statusErr("Pick a keystore file first");
      return;
    }
    try (InputStream in = getContentResolver().openInputStream(pendingKeystoreFile);
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
      StringBuilder sb = new StringBuilder();
      String line;
      while ((line = r.readLine()) != null) sb.append(line);
      WalletStore wallet = new WalletStore(this);
      String addr = wallet.importKeystore(sb.toString(), password);
      savePass(password);
      pendingKeystoreFile = null;
      statusOk("Imported " + addr);
      show(1);
    } catch (Exception e) {
      statusErr("Import failed: " + e.getMessage());
    }
  }

  void importWalletsFile(Uri uri) {
    status("Reading wallets.json…");
    new Thread(
            () -> {
              try (InputStream in = getContentResolver().openInputStream(uri);
                  BufferedReader r =
                      new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = r.readLine()) != null) sb.append(line);
                WalletsJsonStore store = new WalletsJsonStore(this);
                int n =
                    store.importJson(
                        sb.toString(),
                        store.v1MasterKeySpec(),
                        (done, total) -> {
                          if (total > 4 && done % 16 == 0 || done == total)
                            status("Verifying wallets… " + done + "/" + total);
                        });
                final int count = n;
                runOnUiThread(
                    () -> {
                      statusOk(
                          "Imported "
                              + count
                              + " wallet(s) — all addresses verified. Tap one to activate it.");
                      shownLimit = 30;
                      show(1);
                    });
              } catch (Exception e) {
                statusErr("Import failed: " + e.getMessage());
              }
            },
            "wallets-import")
        .start();
  }

  void exportKeystoreTo(Uri uri) {
    try {
      WalletStore wallet = new WalletStore(this);
      String pass = readPass();
      if (pass == null || pass.isEmpty()) {
        statusErr("No app password stored — unlock the wallet first");
        return;
      }
      String json = wallet.exportKeystore(pass);
      writeTextToUri(uri, json);
      statusOk("Keystore exported (" + json.length() + " bytes)");
    } catch (Exception e) {
      statusErr("Export failed: " + e.getMessage());
    }
  }

  void exportWalletsTo(Uri uri) {
    new Thread(
            () -> {
              try {
                WalletsJsonStore store = new WalletsJsonStore(this);
                String json;
                int count;
                if (!store.isEmpty()) {
                  json = store.exportJson();
                  count = store.size();
                } else {
                  WalletStore wallet = new WalletStore(this);
                  WalletsJson.Entry e = wallet.toWalletsJsonEntry();
                  if (e == null) {
                    statusErr(
                        "Nothing to export — import wallets.json first, or import a mnemonic (keystore-only wallets cannot produce wallets.json)");
                    return;
                  }
                  List<WalletsJson.Entry> one = new ArrayList<>();
                  one.add(e);
                  json = WalletsJson.export(one);
                  count = 1;
                }
                writeTextToUri(uri, json);
                final int c = count;
                statusOk(
                    "Exported "
                        + c
                        + " wallet(s) to wallets.json (enc:v2, faucet + DID fields included)");
              } catch (Exception e) {
                statusErr("Export failed: " + e.getMessage());
              }
            },
            "wallets-export")
        .start();
  }

  void writeTextToUri(Uri uri, String text) throws Exception {
    try (OutputStream os = getContentResolver().openOutputStream(uri, "wt")) {
      os.write(text.getBytes(StandardCharsets.UTF_8));
    }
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
    rows.sort(
        (a, b) ->
            Long.compare(b.ok, a.ok) != 0
                ? Long.compare(b.ok, a.ok)
                : Long.compare(a.fail, b.fail));
    LinearLayout list = card();
    list.addView(
        text(
            String.format(
                Locale.US, "%-12s %-8s %-6s %-6s %s", "miner", "ok", "fail", "rate", "status"),
            DIM,
            11));
    if (rows.isEmpty()) list.addView(text("no sessions yet", DIM, 12));
    for (AgentState.MinerStat m : rows) {
      String status =
          (m.proven() ? "proven " : "")
              + (svc != null && svc.loop != null && svc.loop.state.cooling(m.miner, svc.loop.cfg)
                  ? "cooling"
                  : "");
      list.addView(
          text(
              String.format(
                  Locale.US,
                  "%-12s %-8d %-6d %-6.2f %s %s",
                  m.miner.substring(0, Math.min(12, m.miner.length())) + "…",
                  m.ok,
                  m.fail,
                  m.rate(),
                  m.lastModel,
                  status),
              TXT,
              12));
    }
    c.addView(list);
    c.addView(
        button(
            null,
            "Reset failure counters",
            0xFF455A64,
            v -> {
              if (svc != null && svc.loop != null) {
                svc.loop.resetFails();
                status("Cleared");
                show(2);
              } else statusErr("Agent not running");
            }));
    c.addView(
        button(
            null,
            "Refresh tracker & offers",
            ACCENT,
            v -> {
              network.flop.agent.net.OffersClient.tracker(null)
                  .thenAccept(m -> status("tracker: " + m.size() + " miners"));
            }));
    pageHost.addView(scroll(c));
  }

  // ---------- LOGS ----------

  void renderLogs() {
    LinearLayout c = column();
    c.addView(title("Live log"));
    LinearLayout bar = new LinearLayout(this);
    bar.setOrientation(LinearLayout.HORIZONTAL);
    Button share =
        button(
            null,
            "Share log",
            ACCENT,
            v -> {
              StringBuilder sb = new StringBuilder();
              synchronized (AgentService.LOG) {
                for (String l : AgentService.LOG) sb.append(l).append('\n');
              }
              Intent send = new Intent(Intent.ACTION_SEND);
              send.setType("text/plain");
              send.putExtra(Intent.EXTRA_TEXT, sb.toString());
              startActivity(Intent.createChooser(send, "Share Flop App log"));
            });
    share.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));
    Button refresh = button(null, "Refresh", 0xFF455A64, v -> show(3));
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
    lp.leftMargin = dip(8);
    refresh.setLayoutParams(lp);
    bar.addView(share);
    bar.addView(refresh);
    c.addView(bar);
    LinearLayout box = card();
    synchronized (AgentService.LOG) {
      int from = Math.max(0, AgentService.LOG.size() - 400);
      for (int i = from; i < AgentService.LOG.size(); i++)
        box.addView(text(AgentService.LOG.get(i), TXT, 11));
      if (AgentService.LOG.isEmpty()) box.addView(text("(empty — start the agent)", DIM, 12));
    }
    ScrollView sv = scroll(box);
    sv.post(() -> sv.fullScroll(View.FOCUS_DOWN));
    c.addView(sv, new LinearLayout.LayoutParams(-1, 0, 1f));
    pageHost.addView(c);
  }

  // ---------- SETTINGS ----------

  static final String[][] FIELDS = {
    {"rpc", "RPC (wss://…)"},
    {"rpcFallback", "RPC fallback"},
    {"offersUrl", "Offers feed URL"},
    {"indexerUrl", "Offer indexer URL"},
    {"trackerUrl", "Settle tracker URL"},
    {"faucetEndpoint", "Faucet URL"},
    {"sessionVia", "Session via (auto/offer/force)"},
    {"modelRank", "Model rank (comma list)"},
    {"parallel", "Parallel sessions"},
    {"staggerS", "Stagger (s)"},
    {"openHoldS", "Open hold (s)"},
    {"escrowMin", "Escrow floor min (FLOP)"},
    {"escrowMax", "Escrow max (FLOP)"},
    {"escrowFrac", "Escrow fraction"},
    {"reserve", "Reserve (FLOP)"},
    {"floorMid", "Mid-fee floor"},
    {"floorHigh", "High-fee floor"},
    {"maxFeeMult", "Max fee multiplier (x)"},
    {"highFee", "High-fee threshold"},
    {"lowFee", "Low-fee threshold"},
    {"feeWaitS", "Fee wait (s)"},
    {"maxClaims24h", "Max claims / 24h"},
    {"earlyClaimBelow", "Early claim below"},
    {"maxSessionsPerDay", "Max sessions / day"},
    {"probeEscrow", "Probe escrow (0 = mode floor)"},
    {"stopPct", "Stop at % of high (0 = off)"},
    {"maxTokens", "Max tokens"},
    {"maxDuration", "Max duration (blocks)"},
    {"sessionTimeoutS", "Session timeout (s)"},
    {"refundPollS", "Refund poll (s)"},
    {"refundBatch", "Refund batch size"},
    {"trackMinRate", "Tracker min rate"},
    {"trackBadRate", "Tracker bad rate"},
    {"ownMiners", "Own miners (never buy, ss58 list)"},
    {"preferMiners", "Prefer miners (ss58@endpoint@model)"},
  };

  void renderSettings() {
    LinearLayout c = column();
    c.addView(title("Settings"));

    LinearLayout dev = card();
    dev.addView(label("Device & permissions"));
    TextView notifState =
        text(
            "Agent notifications: " + (notificationsGranted() ? "allowed" : "blocked"),
            notificationsGranted() ? OK : ERR,
            13);
    notifState.setTag("view:notif-state");
    dev.addView(notifState);
    dev.addView(
        text(
            "Alerts for settles, refills, refunds and errors need notification permission (Android 13+).",
            DIM,
            11));
    if (!notificationsGranted()) {
      if (notifPermanentlyDenied()) {
        dev.addView(button("btn:notif-settings", "Open settings", ACCENT, v -> openAppSettings()));
      } else {
        dev.addView(
            button(
                "btn:allow-notif", "Allow notifications", ACCENT, v -> requestNotifPermission()));
      }
    }
    TextView batteryState =
        text(
            "Battery optimization: "
                + (batteryIgnored()
                    ? "exempted (best for long runs)"
                    : "active — Android may pause the agent"),
            batteryIgnored() ? OK : WARN,
            13);
    batteryState.setPadding(0, dip(8), 0, 0);
    dev.addView(batteryState);
    if (!batteryIgnored()) {
      dev.addView(
          text("Exempt the app so the agent keeps signing while the screen is off.", DIM, 11));
      dev.addView(
          button(
              "btn:battery-opt",
              "Allow reliable background run",
              ACCENT,
              v -> requestBatteryExemption()));
    }
    c.addView(dev);

    Config cfg = Config.load(this);
    final List<Object[]> editors = new ArrayList<>();
    LinearLayout box = card();
    for (String[] f : FIELDS) {
      box.addView(text(f[1], DIM, 11));
      boolean isNum =
          f[0].matches(
              "parallel|staggerS|openHoldS|feeWaitS|maxClaims24h|maxSessionsPerDay|maxTokens|maxDuration|sessionTimeoutS|refundPollS|refundBatch");
      boolean isDec =
          f[0].matches(
              "escrowMin|escrowMax|escrowFrac|reserve|floorMid|floorHigh|maxFeeMult|highFee|lowFee|earlyClaimBelow|probeEscrow|stopPct|trackMinRate|trackBadRate");
      String cur;
      try {
        java.lang.reflect.Field field = Config.class.getField(f[0]);
        Object v = field.get(cfg);
        cur = String.valueOf(v);
      } catch (Exception e) {
        cur = "";
      }
      EditText e = edit(null, "", false, cur);
      e.setTextSize(13);
      editors.add(new Object[] {f[0], e, isNum, isDec});
      box.addView(e);
    }
    c.addView(box);
    LinearLayout notif = card();
    notif.addView(label("Notifications"));
    String[][] ns = {
      {"notifications", "All notifications"},
      {"notifySettles", "Settles"},
      {"notifyRefills", "Refills"},
      {"notifyRefunds", "Refunds"},
      {"notifyErrors", "Errors"}
    };
    for (String[] n : ns) {
      android.widget.CheckBox cb = new android.widget.CheckBox(this);
      cb.setText(n[1]);
      cb.setTextColor(TXT);
      try {
        java.lang.reflect.Field field = Config.class.getField(n[0]);
        cb.setChecked(field.getBoolean(cfg));
      } catch (Exception ignore) {
      }
      cb.setOnCheckedChangeListener(
          (v, checked) -> {
            getSharedPreferences("flop_config", MODE_PRIVATE)
                .edit()
                .putBoolean(n[0], checked)
                .apply();
          });
      notif.addView(cb);
    }
    c.addView(notif);
    c.addView(
        button(
            null,
            "Save settings",
            ACCENT,
            v -> {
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
              status("Settings saved — restart the agent to apply");
              show(4);
            }));
    c.addView(
        text(
            "Defaults mirror flop-agent-toolkit v8 (flop.env). Changing escrow/fee rules changes real spending behavior — change only what you understand.",
            DIM,
            11));
    pageHost.addView(scroll(c));
  }

  static final class SharedPreferencesHolder {
    final android.content.SharedPreferences p;

    SharedPreferencesHolder(Context ctx) {
      p = ctx.getSharedPreferences("flop_config", Context.MODE_PRIVATE);
    }

    void putInt(String k, String v) {
      try {
        p.edit().putInt(k, Integer.parseInt(v)).apply();
      } catch (Exception ignore) {
      }
    }

    void putDbl(String k, String v) {
      try {
        p.edit().putString(k, v).apply();
      } catch (Exception ignore) {
      }
    }

    void putStr(String k, String v) {
      try {
        p.edit().putString(k, v).apply();
      } catch (Exception ignore) {
      }
    }
  }
}
