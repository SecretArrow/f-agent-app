package network.flop.agent.ui;

import android.view.View;
import android.widget.EditText;
import android.widget.TextView;

import androidx.test.core.app.ApplicationProvider;

import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.util.ArrayDeque;
import java.util.Deque;

import network.flop.agent.TestSupport;
import network.flop.agent.wallet.WalletsJsonStore;
import network.flop.agent.wallet.WalletStore;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * E2E UI journeys (Robolectric, fast — no emulator): real MainActivity with
 * real wallet crypto, driven through the programmatic views the way a user
 * would. Feedback must appear inline in the status bar — never a dialog.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public final class MainActivityJourneyTest {

    static MainActivity launch() {
        return Robolectric.buildActivity(MainActivity.class).setup().get();
    }

    static View find(View root, String tag) {
        Deque<View> queue = new ArrayDeque<>();
        queue.add(root);
        while (!queue.isEmpty()) {
            View view = queue.poll();
            if (tag.equals(view.getTag())) return view;
            if (view instanceof android.view.ViewGroup) {
                android.view.ViewGroup g = (android.view.ViewGroup) view;
                for (int i = 0; i < g.getChildCount(); i++) queue.add(g.getChildAt(i));
            }
        }
        return null;
    }

    static TextView text(View root, String tag) {
        View v = find(root, tag);
        assertNotNull("view with tag " + tag + " not found", v);
        return (TextView) v;
    }

    static void click(View root, String tag) {
        View v = find(root, tag);
        assertNotNull("view with tag " + tag + " not found", v);
        assertTrue(tag + " must be clickable", v.performClick());
    }

    static String statusText(MainActivity a) {
        return ((TextView) find(a.root, "view:status")).getText().toString();
    }

    @Test
    public void allFivePagesRender() {
        MainActivity a = launch();
        for (int p = 0; p < 5; p++) {
            a.show(p);
            assertTrue("page " + p + " rendered", a.pageHost.getChildCount() > 0);
        }
        assertNotNull(find(a.root, "view:status")); // inline status bar is always present
    }

    @Test
    public void createWalletJourney_showsMnemonicInline_thenActivatesWallet() {
        MainActivity a = launch();
        a.show(1); // Wallet tab

        ((EditText) find(a.root, "edit:create-pass")).setText("test-pass-123");
        click(a.root, "btn:create");

        // inline feedback: no dialog, no toast — a status line + a reveal card
        String status = statusText(a);
        assertTrue("status mentions creation: " + status, status.toLowerCase().contains("created"));
        TextView mnemonic = text(a.root, "view:mnemonic");
        assertEquals("mnemonic is 12 words", 12, mnemonic.getText().toString().trim().split("\\s+").length);

        click(a.root, "btn:mnemonic-saved");

        TextView addr = text(a.root, "view:wallet-address");
        assertTrue("active wallet address is ss58", addr.getText().toString().startsWith("5"));
        assertTrue("wallet stored", new WalletStore(a).exists());
    }

    @Test
    public void walletsJsonJourney_importsListsActivatesAndExports() throws Exception {
        // seed the collection exactly like an import would (SAF picker not available in Robolectric)
        JSONObject vectors = new JSONObject(TestSupport.readResource("wallets_vectors.json"));
        JSONObject w = vectors.getJSONObject("walletsJson");
        WalletsJsonStore store = new WalletsJsonStore(ApplicationProvider.getApplicationContext());
        int n = store.importJson(w.getJSONArray("entries").toString(), w.getString("v1MasterKeyHex"), null);
        assertEquals(4, n);

        MainActivity a = launch();
        a.show(1);

        // all four entries are listed, the active one is highlighted
        for (int id = 1; id <= 4; id++) assertNotNull("row #" + id, find(a.root, "row:wallet-" + id));

        // activate wallet #2 (master mnemonic //50) and check the agent wallet follows
        click(a.root, "row:wallet-2");
        String expectedAddress = vectors.getJSONObject("derive").getJSONObject("idx50").getString("srAddress");
        WalletStore wallet = new WalletStore(a);
        assertEquals("agent wallet switched to entry #2", expectedAddress, wallet.address());
        assertEquals(Integer.valueOf(50), wallet.derivation);
        assertTrue(statusText(a).contains("#2"));
        assertEquals(2, new WalletsJsonStore(a).activeId());

        // the exported collection stays importable end to end
        String exported = new WalletsJsonStore(a).exportJson();
        assertTrue(exported.startsWith("["));
        assertEquals(4, new org.json.JSONArray(exported).length());
    }

    @Test
    public void permissionCardsAppearWhenNotGranted() {
        MainActivity a = launch();
        a.show(4); // Settings
        assertNotNull("battery exemption button offered", find(a.root, "btn:battery-opt"));
        TextView notif = text(a.root, "view:notif-state");
        assertTrue("notification state is visible: " + notif.getText(), notif.getText().toString().contains("notification"));
    }
}
