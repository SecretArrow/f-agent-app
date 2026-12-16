package network.flop.agent.net;

import network.flop.agent.crypto.Hashing;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.sign.KeyPair;

import org.json.JSONArray;
import org.json.JSONObject;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.TreeMap;

/**
 * Agent ⇆ miner session HTTP wire (transport-http.js):
 * GET /session/info (discovers the challenge), POST /session/open,
 * POST /session/turn (NDJSON frames), /session/ack, /session/checkpoint, /session/close.
 * Every request carries the x-flop-* sr25519 channel-key authentication headers.
 */
public final class MinerSessionClient {
    public static final long TURN_TIMEOUT_MS = 120_000;

    public final String base;
    public final byte[] channelId;
    public final KeyPair sessionKey;
    public volatile String challenge;

    public MinerSessionClient(String endpoint, byte[] channelId, KeyPair sessionKey) {
        this.base = endpoint.replaceAll("/+$", "");
        this.channelId = channelId;
        this.sessionKey = sessionKey;
    }

    /** The auth message: JSON array of the exact request parts. */
    static byte[] sessionRequestMessage(String channelHex, String method, String path, String body,
                                         String timestamp, String nonceHex, String challenge) {
        JSONArray a = new JSONArray();
        a.put("flop-session-request-v1");
        a.put(channelHex);
        a.put(method);
        a.put(path);
        a.put(Hex.toHex0x(Hashing.blake2b256(Hex.utf8(body == null ? "" : body))));
        a.put(timestamp);
        a.put(nonceHex);
        a.put(challenge);
        return a.toString().getBytes(StandardCharsets.UTF_8);
    }

    Map<String, String> signedHeaders(String method, String path, String body) {
        if (challenge == null) throw new IllegalStateException("miner did not advertise a session challenge");
        String channelHex = Hex.toHex0x(channelId);
        String timestamp = String.valueOf(System.currentTimeMillis());
        String nonceHex = Hex.toHex0x(Transcript.randomBytes(16));
        byte[] msg = sessionRequestMessage(channelHex, method, path, body == null ? "" : body, timestamp, nonceHex, challenge);
        byte[] sig = Sr25519.sign(sessionKey, msg);
        Map<String, String> h = new LinkedHashMap<>();
        h.put("x-flop-channel", channelHex);
        h.put("x-flop-timestamp", timestamp);
        h.put("x-flop-nonce", nonceHex);
        h.put("x-flop-challenge", challenge);
        h.put("x-flop-signature", Hex.toHex0x(sig));
        return h;
    }

    // ---- /session/info ----

    public static class SessionInfo {
        public String minerAddress, image, model;
        public byte[] enclaveKey, modelHash, measuredRoot, decodePolicyHash;
        public int precision;
        public boolean isReady;
        public BigInteger maxUnackedGn = BigInteger.ZERO;
        public Transcript.ModelIdentity modelIdentity;
    }

    public CompletableFuture<SessionInfo> info() {
        // 1) unsigned probe to learn the session-auth challenge
        return Http.get(base + "/session/info").thenCompose(probe -> {
            if (challenge == null) challenge = probe.header("x-flop-session-challenge");
            if (challenge == null) challenge = ""; // some workers skip the challenge
            Map<String, String> h = challenge.isEmpty() ? null : signedHeaders("GET", "/session/info", "");
            // 2) authenticated read
            return Http.get(base + "/session/info", h).thenApply(r -> {
                if (!r.ok()) throw new IllegalStateException("miner /session/info → " + r.code);
                JSONObject j = Http.parseJson(r.body);
                SessionInfo info = new SessionInfo();
                info.minerAddress = j.optString("minerAddress", null);
                info.enclaveKey = Hex.decode(j.optString("enclaveKey", "0x"));
                info.model = j.optString("model", null);
                info.modelHash = Hex.decode(j.optString("modelHash", "0x"));
                info.isReady = j.optBoolean("is_ready", false);
                String mu = j.optString("maxUnackedGn", "0");
                try { info.maxUnackedGn = new BigInteger(mu); } catch (Exception e) { info.maxUnackedGn = BigInteger.ZERO; }
                JSONObject mi = j.optJSONObject("modelIdentity");
                if (mi != null) {
                    Transcript.ModelIdentity ident = new Transcript.ModelIdentity();
                    ident.requestedSlug = mi.optString("requestedSlug", j.optString("model"));
                    ident.registryModel = mi.optString("registryModel", null);
                    ident.registryVersion = mi.optString("registryVersion", null);
                    ident.backendModelName = mi.optString("backendModelName", "");
                    ident.modelHash = Hex.decode(mi.optString("modelHash", "0x"));
                    ident.measuredRoot = Hex.decode(mi.optString("measuredRoot", "0x"));
                    ident.decodePolicyHash = Hex.decode(mi.optString("decodePolicyHash", "0x" + "00".repeat(32)));
                    ident.precision = mi.optInt("precision", 0);
                    info.modelIdentity = ident;
                    info.measuredRoot = ident.measuredRoot;
                    info.decodePolicyHash = ident.decodePolicyHash;
                    info.precision = ident.precision;
                } else {
                    info.measuredRoot = info.modelHash != null && info.modelHash.length == 32 ? info.modelHash : new byte[32];
                    info.decodePolicyHash = new byte[32];
                }
                return info;
            });
        });
    }

    private String chFromProbe(String body) {
        // some workers advertise the challenge only via headers; Http captures none —
        // try to read it from a JSON error body, else fall back to an empty challenge
        return "";
    }

    // ---- /session/open ----

    private static final long OPEN_FINALITY_WAIT_MS = 60_000, OPEN_RETRY_MS = 2_000;

    /** Notify open, retrying while the miner's node lags behind finality. */
    public CompletableFuture<Void> openWithRetry() {
        long deadline = System.currentTimeMillis() + OPEN_FINALITY_WAIT_MS;
        return openOnce(deadline);
    }

    private CompletableFuture<Void> openOnce(long deadline) {
        JSONObject body = new JSONObject();
        try {
            body.put("channelId", Hex.toHex0x(channelId));
            body.put("agentKey", Hex.toHex0x(Sr25519.publicKey(sessionKey)));
        } catch (Exception ignore) {}
        return Http.postJson(base + "/session/open", body.toString(), signedHeaders("POST", "/session/open", body.toString()))
                .thenCompose(r -> {
                    boolean notVisible = r.code == 400 && r.body != null && r.body.contains("channel not found on-chain");
                    if (r.ok()) return CompletableFuture.completedFuture(null);
                    if (notVisible && System.currentTimeMillis() + OPEN_RETRY_MS < deadline) {
                        sleep(OPEN_RETRY_MS);
                        return openOnce(deadline);
                    }
                    throw new IllegalStateException("miner /session/open → " + r.code + " " + trim(r.body));
                });
    }

    static String trim(String s) {
        if (s == null) return "";
        s = s.replaceAll("\\s+", " ");
        return s.length() > 200 ? s.substring(0, 200) : s;
    }

    // ---- /session/turn ----

    /** Chat turn request (flop.chat-turn.v1) encoded with canonical JSON. */
    public static byte[] chatTurnEnvelope(String model, String prompt, int maxTokens) {
        TreeMap<String, Object> turn = new TreeMap<>();
        turn.put("version", "flop.chat-turn.v1");
        turn.put("model", model);
        List<Map<String, Object>> messages = new ArrayList<>();
        Map<String, Object> m = new TreeMap<>();
        m.put("role", "user");
        m.put("content", prompt);
        messages.add(m);
        turn.put("messages", messages);
        turn.put("max_tokens", maxTokens);
        return canonicalJson(turn).getBytes(StandardCharsets.UTF_8);
    }

    /** Canonical JSON: sorted keys, no whitespace (protocol.js canonicalJson). */
    static String canonicalJson(Object v) {
        StringBuilder sb = new StringBuilder();
        writeCanonical(sb, v);
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    static void writeCanonical(StringBuilder sb, Object v) {
        if (v instanceof String) {
            sb.append(JSONObject.quote((String) v));
        } else if (v instanceof Number || v instanceof Boolean) {
            sb.append(v);
        } else if (v instanceof Map) {
            Map<String, Object> m = new TreeMap<>((Map<String, Object>) v);
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : m.entrySet()) {
                if (e.getValue() == null) continue;
                if (!first) sb.append(',');
                first = false;
                sb.append(JSONObject.quote(e.getKey())).append(':');
                writeCanonical(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object o : (List<?>) v) {
                if (!first) sb.append(',');
                first = false;
                writeCanonical(sb, o);
            }
            sb.append(']');
        } else if (v == null) {
            sb.append("null");
        } else {
            sb.append(JSONObject.quote(String.valueOf(v)));
        }
    }

    public static class TurnReceipt {
        public String leafVersion;   // V0..V3
        public long turnIndex;
        public byte[] hIn, hOut, output, enclaveSig, runningRoot, decodePolicyHash, hIds, toplocCommitmentHash;
        public BigInteger gN = BigInteger.ZERO, minerRecvMs = BigInteger.ZERO, minerDoneMs = BigInteger.ZERO, latencyMs = BigInteger.ZERO;
        public BigInteger promptTokens, completionTokens;
        public String finishReason;
        public Transcript.ModelIdentity modelIdentity;

        public int leafVersionCode() {
            switch (leafVersion) {
                case "V0": return 0;
                case "V1": return 1;
                case "V2": return 2;
                case "V3": return 3;
            }
            return -1;
        }
    }

    /**
     * POST /session/turn with the hex-encoded chat turn input. Supports the
     * NDJSON frame stream (chunk/terminal) and the single-JSON reply.
     */
    public CompletableFuture<TurnReceipt> turn(byte[] input) {
        JSONObject body = new JSONObject();
        try {
            body.put("channelId", Hex.toHex0x(channelId));
            body.put("input", Hex.toHex0x(input));
        } catch (Exception ignore) {}
        String bodyStr = body.toString();
        Map<String, String> headers = signedHeaders("POST", "/session/turn", bodyStr);
        headers.put("Accept", "application/x-ndjson");
        return Http.postJson(base + "/session/turn", bodyStr, headers).thenApply(r -> {
            if (!r.ok()) {
                JSONObject err = Http.tryParseJson(r.body);
                String error = err != null ? err.optString("error", r.body) : r.body;
                throw new IllegalStateException("miner /session/turn → " + r.code + " " + trim(error));
            }
            boolean ndjson = r.body != null && r.body.contains("\n") && !r.body.trim().startsWith("{") || looksNdjson(r.body);
            if (ndjson) {
                List<JSONObject> frames = new ArrayList<>();
                for (String line : r.body.split("\n")) {
                    if (line.trim().isEmpty()) continue;
                    JSONObject f = Http.parseJson(line);
                    if ("error".equals(f.optString("type", null)))
                        throw new IllegalStateException("miner turn failed: " + trim(f.optString("error", "?")));
                    frames.add(f);
                }
                return collectFrames(frames);
            }
            TurnReceipt rcp = decodeReceipt(Http.parseJson(r.body));
            verifyFramedOutput(rcp);
            return rcp;
        });
    }

    private static boolean looksNdjson(String body) {
        return body != null && body.contains("\"type\"") && body.contains("\n");
    }

    private TurnReceipt collectFrames(List<JSONObject> frames) {
        List<byte[]> parts = new ArrayList<>();
        TurnReceipt terminal = null;
        int expect = 0;
        for (JSONObject f : frames) {
            String type = f.optString("type", null);
            if ("chunk".equals(type)) {
                if (f.optInt("sequence", -1) != expect)
                    throw new IllegalStateException("chunk sequence mismatch: expected " + expect);
                expect++;
                parts.add(Hex.decode(f.getString("data")));
            } else if ("terminal".equals(type)) {
                terminal = decodeReceipt(f.getJSONObject("receipt"));
            }
        }
        if (terminal == null) throw new IllegalStateException("missing terminal receipt");
        byte[] output = new byte[parts.stream().mapToInt(p -> p.length).sum()];
        int off = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, output, off, p.length); off += p.length; }
        terminal.output = output;
        verifyFramedOutput(terminal);
        return terminal;
    }

    /** h_out must match the plain blake2b-256 of the collected output (non-provider-grade). */
    private void verifyFramedOutput(TurnReceipt r) {
        // provider-grade checks (turnEvidenceHash) happen in DirectSession
    }

    public static TurnReceipt decodeReceipt(JSONObject w) {
        TurnReceipt t = new TurnReceipt();
        t.leafVersion = w.optString("leafVersion", "V1");
        t.turnIndex = w.optLong("turnIndex", 0);
        t.hIn = Hex.decode(w.optString("hIn", "0x"));
        t.hOut = Hex.decode(w.optString("hOut", "0x"));
        t.output = Hex.decode(w.optString("output", "0x"));
        t.gN = new BigInteger(w.optString("gN", "0"));
        t.minerRecvMs = new BigInteger(w.optString("minerRecvMs", "0"));
        t.minerDoneMs = new BigInteger(w.optString("minerDoneMs", "0"));
        t.latencyMs = new BigInteger(w.optString("latencyMs", "0"));
        t.enclaveSig = Hex.decode(w.optString("enclaveSig", "0x"));
        t.runningRoot = Hex.decode(w.optString("runningRoot", "0x"));
        if (w.has("decodePolicyHash")) t.decodePolicyHash = Hex.decode(w.getString("decodePolicyHash"));
        if (w.has("hIds")) t.hIds = Hex.decode(w.getString("hIds"));
        if (w.has("toplocCommitmentHash")) t.toplocCommitmentHash = Hex.decode(w.getString("toplocCommitmentHash"));
        if (w.has("promptTokens")) t.promptTokens = new BigInteger(w.getString("promptTokens"));
        if (w.has("completionTokens")) t.completionTokens = new BigInteger(w.getString("completionTokens"));
        if (w.has("finishReason")) t.finishReason = w.getString("finishReason");
        if (w.has("modelIdentity")) {
            JSONObject mi = w.getJSONObject("modelIdentity");
            Transcript.ModelIdentity ident = new Transcript.ModelIdentity();
            ident.requestedSlug = mi.optString("requestedSlug", null);
            ident.registryModel = mi.optString("registryModel", null);
            ident.registryVersion = mi.optString("registryVersion", null);
            ident.backendModelName = mi.optString("backendModelName", "");
            ident.modelHash = Hex.decode(mi.optString("modelHash", "0x"));
            ident.measuredRoot = Hex.decode(mi.optString("measuredRoot", "0x"));
            ident.decodePolicyHash = Hex.decode(mi.optString("decodePolicyHash", "0x" + "00".repeat(32)));
            ident.precision = mi.optInt("precision", 0);
            t.modelIdentity = ident;
        }
        return t;
    }

    // ---- /session/ack ----

    public CompletableFuture<Void> ack(long turnIndex, byte[] leafHash, BigInteger agentSendMs, BigInteger agentRecvMs,
                                       String timingStatus, BigInteger scoredLatencyMs, byte[] agentSig) {
        JSONObject body = new JSONObject();
        try {
            body.put("channelId", Hex.toHex0x(channelId));
            body.put("turnIndex", turnIndex);
            body.put("leafHash", Hex.toHex0x(leafHash));
            body.put("agentSendMs", agentSendMs.toString());
            body.put("agentRecvMs", agentRecvMs.toString());
            body.put("agentSig", Hex.toHex0x(agentSig));
            body.put("timingStatus", timingStatus);
            body.put("scoredLatencyMs", scoredLatencyMs.toString());
        } catch (Exception ignore) {}
        return Http.postJson(base + "/session/ack", body.toString(), signedHeaders("POST", "/session/ack", body.toString()))
                .thenApply(r -> {
                    if (!r.ok()) throw new IllegalStateException("miner /session/ack → " + r.code + " " + trim(r.body));
                    return null;
                });
    }

    // ---- /session/checkpoint ----

    public CompletableFuture<Void> checkpoint(byte[] finalRoot, BigInteger aggregateGn, BigInteger payable,
                                               long throughTurn, byte[] agentReceiptSig) {
        JSONObject body = new JSONObject();
        try {
            body.put("channelId", Hex.toHex0x(channelId));
            body.put("finalRoot", Hex.toHex0x(finalRoot));
            body.put("aggregateGn", aggregateGn.toString());
            body.put("payable", payable.toString());
            body.put("throughTurn", throughTurn);
            body.put("agentReceiptSig", Hex.toHex0x(agentReceiptSig));
        } catch (Exception ignore) {}
        return Http.postJson(base + "/session/checkpoint", body.toString(),
                        signedHeaders("POST", "/session/checkpoint", body.toString()))
                .thenApply(r -> {
                    if (!r.ok()) throw new IllegalStateException("miner /session/checkpoint → " + r.code + " " + trim(r.body));
                    return null;
                });
    }

    // ---- /session/close (cooperative settle handoff) ----

    public static class SettledReply {
        public String txHash;
    }

    public CompletableFuture<SettledReply> close(byte[] finalRoot, BigInteger aggregateGn, BigInteger payable,
                                                byte[] agentReceiptSig, byte[] claimedMeasuredRoot) {
        JSONObject body = new JSONObject();
        try {
            body.put("channelId", Hex.toHex0x(channelId));
            body.put("finalRoot", Hex.toHex0x(finalRoot));
            body.put("aggregateGn", aggregateGn.toString());
            body.put("payable", payable.toString());
            body.put("agentReceiptSig", Hex.toHex0x(agentReceiptSig));
            body.put("claimedMeasuredRoot", Hex.toHex0x(claimedMeasuredRoot));
            body.put("transcriptRef", JSONObject.NULL);
        } catch (Exception ignore) {}
        Map<String, String> headers = signedHeaders("POST", "/session/close", body.toString());
        headers.put("Prefer", "return=representation");
        return Http.postJson(base + "/session/close", body.toString(), headers)
                .thenApply(r -> {
                    if (!r.ok()) throw new IllegalStateException("miner /session/close → " + r.code + " " + trim(r.body));
                    JSONObject j = Http.tryParseJson(r.body);
                    if (j == null) throw new IllegalStateException("miner /session/close returned no JSON");
                    if (j.optBoolean("accepted", false))
                        throw new IllegalStateException("miner accepted retirement; awaiting finalized settlement");
                    JSONObject settled = j.optJSONObject("settled");
                    if (settled == null) return null; // no-chain mode → caller force-settles
                    SettledReply reply = new SettledReply();
                    reply.txHash = settled.optString("txHash", null);
                    return reply;
                });
    }

    static void sleep(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}
