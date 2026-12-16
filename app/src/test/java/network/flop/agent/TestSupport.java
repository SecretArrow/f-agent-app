package network.flop.agent;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import network.flop.agent.crypto.Mnemonic;

/** Shared helpers for the JVM + Robolectric test suites (CI runs them via testDebugUnitTest). */
public final class TestSupport {
    private TestSupport() {}

    /** Read a test resource from the classpath, falling back to well-known on-disk locations. */
    public static String readResource(String name) throws Exception {
        InputStream in = TestSupport.class.getClassLoader().getResourceAsStream(name);
        if (in != null) {
            try (InputStream i = in) { return read(i); }
        }
        for (String base : new String[]{"app/src/test/resources", "src/test/resources", "f-agent-app/app/src/test/resources"}) {
            File f = new File(base, name);
            if (f.isFile()) {
                try (FileInputStream i = new FileInputStream(f)) { return read(i); }
            }
        }
        throw new IllegalStateException("test resource not found: " + name);
    }

    /** Load the BIP39 wordlist for pure-JVM tests (the app itself loads it from assets). */
    public static void loadWordlist() throws Exception {
        InputStream in = TestSupport.class.getClassLoader().getResourceAsStream("bip39_english.txt");
        if (in != null) {
            try (InputStream i = in) { Mnemonic.load(new InputStreamReader(i, StandardCharsets.UTF_8)); }
            return;
        }
        for (String base : new String[]{"app/src/main/assets", "src/main/assets", "f-agent-app/app/src/main/assets"}) {
            File f = new File(base, "bip39_english.txt");
            if (f.isFile()) {
                try (FileInputStream i = new FileInputStream(f)) {
                    Mnemonic.load(new InputStreamReader(i, StandardCharsets.UTF_8));
                }
                return;
            }
        }
        throw new IllegalStateException("bip39 wordlist not found");
    }

    static String read(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        return out.toString(StandardCharsets.UTF_8.name());
    }
}
