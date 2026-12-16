package network.flop.agent.wallet;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * The app-private wallets.json collection (same format as the flop-testnet
 * file): imported entries live in filesDir/wallets.json with enc:v2 secrets,
 * the active entry id is a preference. Import verifies every address before
 * anything is stored; export hands the exact same format back to the user.
 */
public final class WalletsJsonStore {
    private final Context ctx;
    public final List<WalletsJson.Entry> entries = new ArrayList<>();
    public volatile String lastError;

    public WalletsJsonStore(Context ctx) {
        this.ctx = ctx;
        load();
    }

    public boolean isEmpty() { return entries.isEmpty(); }

    public int size() { return entries.size(); }

    /** Import (decrypt + verify every address) and persist a whole wallets.json array. */
    public synchronized int importJson(String json, String v1MasterKeySpec, WalletsJson.Progress progress) throws Exception {
        List<WalletsJson.Entry> parsed = WalletsJson.parse(json, v1MasterKeySpec, progress);
        entries.clear();
        entries.addAll(parsed);
        save();
        if (activeId() != 0 && find(activeId()) == null) {
            setActive(entries.isEmpty() ? 0 : entries.get(0).id);
        }
        return parsed.size();
    }

    public synchronized void save() throws Exception {
        String json = WalletsJson.export(entries);
        try (FileOutputStream fos = ctx.openFileOutput("wallets.json", Context.MODE_PRIVATE)) {
            fos.write(json.getBytes(StandardCharsets.UTF_8));
        }
        File f = new File(ctx.getFilesDir(), "wallets.json");
        f.setReadable(false, false);
        f.setReadable(true, true);
    }

    void load() {
        try (FileInputStream fis = ctx.openFileInput("wallets.json")) {
            byte[] b = new byte[fis.available()];
            int n = fis.read(b);
            String json = new String(b, 0, n, StandardCharsets.UTF_8);
            entries.clear();
            entries.addAll(WalletsJson.parse(json, v1MasterKeySpec(), null));
        } catch (java.io.FileNotFoundException noFileYet) {
            // no collection stored yet — perfectly normal
        } catch (Exception e) {
            lastError = e.getMessage();
        }
    }

    public WalletsJson.Entry find(int id) {
        for (WalletsJson.Entry e : entries) if (e.id == id) return e;
        return null;
    }

    public int activeId() {
        return ctx.getSharedPreferences("flop_pref", Context.MODE_PRIVATE).getInt("wallets_active_id", 0);
    }

    public void setActive(int id) {
        ctx.getSharedPreferences("flop_pref", Context.MODE_PRIVATE).edit().putInt("wallets_active_id", id).apply();
    }

    public WalletsJson.Entry active() {
        return find(activeId());
    }

    public String exportJson() throws Exception {
        return WalletsJson.export(entries);
    }

    public void clear() {
        entries.clear();
        ctx.deleteFile("wallets.json");
        setActive(0);
    }

    /** Legacy enc:v1 master key (FLOP_SECRETS_KEY) — optional, only needed for old files. */
    public String v1MasterKeySpec() {
        return ctx.getSharedPreferences("flop_pref", Context.MODE_PRIVATE).getString("flop_secrets_key", "");
    }

    public void setV1MasterKeySpec(String s) {
        ctx.getSharedPreferences("flop_pref", Context.MODE_PRIVATE).edit()
                .putString("flop_secrets_key", s == null ? "" : s.trim()).apply();
    }
}
