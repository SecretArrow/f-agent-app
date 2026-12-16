package network.flop.agent;

import android.app.Application;

import network.flop.agent.crypto.Mnemonic;
import network.flop.agent.service.Notifier;

/** Loads the BIP39 wordlist and notification channels once. */
public final class App extends Application {
    @Override public void onCreate() {
        super.onCreate();
        try {
            Mnemonic.load(new java.io.InputStreamReader(getAssets().open("bip39_english.txt"), java.nio.charset.StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("bip39 wordlist missing", e);
        }
        Notifier.createChannels(this);
    }
}
