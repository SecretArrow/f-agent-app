package network.flop.agent.chain;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * JSON-RPC over WebSocket to the FLOP Substrate node, with request/response
 * correlation, subscriptions, timeouts and RPC fallback. All methods return
 * futures; the caller serializes wallet transactions (single tx chain).
 */
public final class SubstrateRpc {
    public interface Sub {
        void cancel();
    }

    private static final int RPC_TIMEOUT_MS = 30_000;
    private final String[] urls;
    private final OkHttpClient http;
    private final ExecutorService io = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "flop-rpc");
        t.setDaemon(true);
        return t;
    });
    private final AtomicLong nextId = new AtomicLong(1);
    private final Map<Long, CompletableFuture<Object>> pending = new ConcurrentHashMap<>();
    private final Map<String, Consumer<JSONObject>> subscriptions = new ConcurrentHashMap<>();
    private final Map<Long, String> subById = new ConcurrentHashMap<>();
    private volatile WebSocket ws;
    private volatile String currentUrl;
    private volatile boolean closed;
    private final Object connectLock = new Object();

    public SubstrateRpc(String[] urls, OkHttpClient http) {
        this.urls = urls;
        this.http = http;
    }

    public String currentUrl() { return currentUrl; }
    public boolean isConnected() { return ws != null; }

    /** Connect to the first reachable RPC; validates the genesis hash when expectedGenesis != null. */
    public void connect(String expectedGenesis) throws Exception {
        Exception last = null;
        for (String url : urls) {
            try {
                WebSocket w = open(url);
                // probe genesis
                Object g = request("chain_getBlockHash", new Object[]{0}, 30_000).get();
                if (expectedGenesis != null && !expectedGenesis.equalsIgnoreCase(String.valueOf(g))) {
                    w.close(1000, "genesis mismatch");
                    throw new IllegalStateException("rpc " + url + " is not FLOP Testnet");
                }
                synchronized (connectLock) {
                    this.ws = w;
                    this.currentUrl = url;
                }
                return;
            } catch (Exception e) {
                last = e;
            }
        }
        throw new IllegalStateException("no RPC reachable: " + (last == null ? "?" : last.getMessage()), last);
    }

    private WebSocket open(String url) {
        AtomicBoolean ok = new AtomicBoolean(false);
        CompletableFuture<Void> opened = new CompletableFuture<>();
        WebSocket w = http.newWebSocket(new Request.Builder().url(url).build(), new WebSocketListener() {
            @Override public void onOpen(WebSocket webSocket, Response response) { opened.complete(null); }

            @Override public void onMessage(WebSocket webSocket, String text) { handleMessage(text); }

            @Override public void onFailure(WebSocket webSocket, Throwable t, Response response) {
                failAll(t);
                opened.completeExceptionally(t);
            }

            @Override public void onClosed(WebSocket webSocket, int code, String reason) {
                failAll(new IllegalStateException("websocket closed: " + code));
            }
        });
        try {
            opened.get(15, TimeUnit.SECONDS);
        } catch (Exception e) {
            w.cancel();
            throw new IllegalStateException("ws open failed: " + url, e);
        }
        return w;
    }

    private void failAll(Throwable t) {
        for (CompletableFuture<Object> f : pending.values()) f.completeExceptionally(t);
        pending.clear();
        for (String k : subscriptions.keySet()) subscriptions.remove(k);
        subById.clear();
    }

    private void handleMessage(String text) {
        try {
            JSONObject m = new JSONObject(text);
            long id = m.optLong("id", -1);
            if (id >= 0) {
                CompletableFuture<Object> f = pending.remove(id);
                if (f != null) {
                    if (m.has("error")) {
                        JSONObject err = m.getJSONObject("error");
                        f.completeExceptionally(new RpcException(err.optInt("code", -1), err.optString("message", "rpc error")));
                    } else {
                        f.complete(m.opt("result"));
                    }
                }
                return;
            }
            // subscription notification
            JSONObject p = m.optJSONObject("params");
            if (p != null && p.has("subscription") && p.has("result")) {
                String sid = String.valueOf(p.opt("subscription"));
                Consumer<JSONObject> cb = subscriptions.get(sid);
                if (cb != null) io.execute(() -> cb.accept(p));
            }
        } catch (Exception ignore) {
        }
    }

    public static final class RpcException extends RuntimeException {
        public final int code;

        public RpcException(int code, String message) {
            super(message);
            this.code = code;
        }
    }

    public CompletableFuture<Object> request(String method, Object[] params) {
        return request(method, params, RPC_TIMEOUT_MS);
    }

    public CompletableFuture<Object> request(String method, Object[] params, int timeoutMs) {
        long id = nextId.getAndIncrement();
        CompletableFuture<Object> future = new CompletableFuture<>();
        if (closed || ws == null) {
            future.completeExceptionally(new IllegalStateException("rpc not connected"));
            return future;
        }
        pending.put(id, future);
        JSONObject req = new JSONObject();
        try {
            req.put("jsonrpc", "2.0");
            req.put("id", id);
            req.put("method", method);
            req.put("params", params == null ? new JSONArray() : new JSONArray(params));
        } catch (Exception e) {
            pending.remove(id);
            future.completeExceptionally(e);
            return future;
        }
        if (!ws.send(req.toString())) {
            pending.remove(id);
            future.completeExceptionally(new IllegalStateException("websocket send failed"));
            return future;
        }
        io.execute(() -> {
            try { Thread.sleep(timeoutMs); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
            CompletableFuture<Object> f = pending.remove(id);
            if (f != null) f.completeExceptionally(new TimeoutException(method + " timeout"));
        });
        return future;
    }

    /** Subscribe (e.g. author_submitAndWatchExtrinsic, state_subscribeStorage). */
    public CompletableFuture<Sub> subscribe(String method, Object[] params, String unsubscribeMethod, Consumer<JSONObject> onUpdate) {
        return request(method, params).thenApply(r -> {
            String sid = String.valueOf(r);
            subscriptions.put(sid, onUpdate);
            return (Sub) () -> {
                subscriptions.remove(sid);
                request(unsubscribeMethod, new Object[]{parseSubId(sid)});
            };
        });
    }

    private Object parseSubId(String sid) {
        try { return Long.parseLong(sid); } catch (Exception e) { return sid; }
    }

    public void close() {
        closed = true;
        if (ws != null) ws.close(1000, "bye");
        http.dispatcher().executorService().shutdown();
    }
}
