package network.flop.agent.net;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.json.JSONObject;

/** Shared HTTP helpers (OkHttp, JSON). */
public final class Http {
  public static final OkHttpClient CLIENT =
      new OkHttpClient.Builder()
          .connectTimeout(20, TimeUnit.SECONDS)
          .readTimeout(65, TimeUnit.SECONDS)
          .writeTimeout(65, TimeUnit.SECONDS)
          .build();

  private Http() {}

  public static class HttpResult {
    public int code;
    public String body;
    public String rayId;
    public final java.util.Map<String, String> headers = new java.util.HashMap<>();

    public String header(String name) {
      for (java.util.Map.Entry<String, String> e : headers.entrySet())
        if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
      return null;
    }

    public boolean ok() {
      return code >= 200 && code < 300;
    }
  }

  public static CompletableFuture<HttpResult> get(String url) {
    return exec(new Request.Builder().url(url).get().build());
  }

  public static CompletableFuture<HttpResult> get(
      String url, java.util.Map<String, String> headers) {
    Request.Builder b = new Request.Builder().url(url).get();
    if (headers != null)
      for (java.util.Map.Entry<String, String> e : headers.entrySet())
        b.addHeader(e.getKey(), e.getValue());
    return exec(b.build());
  }

  public static CompletableFuture<HttpResult> postJson(
      String url, String json, java.util.Map<String, String> headers) {
    Request.Builder b =
        new Request.Builder()
            .url(url)
            .post(RequestBody.create(json, okhttp3.MediaType.parse("application/json")));
    if (headers != null)
      for (java.util.Map.Entry<String, String> e : headers.entrySet())
        b.addHeader(e.getKey(), e.getValue());
    return exec(b.build());
  }

  private static CompletableFuture<HttpResult> exec(Request req) {
    CompletableFuture<HttpResult> f = new CompletableFuture<>();
    CLIENT
        .newCall(req)
        .enqueue(
            new okhttp3.Callback() {
              @Override
              public void onFailure(okhttp3.Call call, IOException e) {
                f.completeExceptionally(e);
              }

              @Override
              public void onResponse(okhttp3.Call call, Response res) throws IOException {
                HttpResult r = new HttpResult();
                r.code = res.code();
                r.body =
                    res.body() != null
                        ? new String(res.body().bytes(), StandardCharsets.UTF_8)
                        : "";
                r.rayId = res.header("cf-ray");
                for (String name : res.headers().names())
                  for (String v : res.headers().values(name)) {
                    String prev = r.headers.get(name);
                    r.headers.put(name, prev == null ? v : prev + ", " + v);
                  }
                res.close();
                f.complete(r);
              }
            });
    return f;
  }

  public static JSONObject parseJson(String s) {
    try {
      return new JSONObject(s.trim());
    } catch (org.json.JSONException e) {
      throw new IllegalStateException("bad json payload", e);
    }
  }

  /** Extract the JSON object inside a possibly noisy text (CLI-style). */
  public static JSONObject tryParseJson(String s) {
    try {
      return parseJson(s);
    } catch (Exception e) {
      int start = s.indexOf('{');
      int end = s.lastIndexOf('}');
      if (start >= 0 && end > start) {
        try {
          return parseJson(s.substring(start, end + 1));
        } catch (Exception ignore) {
        }
      }
      return null;
    }
  }
}
