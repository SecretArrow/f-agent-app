package network.flop.agent.net;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.CompletableFuture;
import network.flop.agent.crypto.Hex;
import network.flop.agent.crypto.Sr25519;
import network.flop.agent.schnorrkel.sign.KeyPair;
import org.json.JSONObject;

/**
 * FLOP Testnet agent faucet client — the D10 agent-claim protocol the CLI uses (GET /chain, GET
 * /limits, POST /v1/testnet/agent-claims with an sr25519 signature over
 * "flop-faucet-agent/v1|<genesis>|<address>|<nonce>").
 */
public final class FaucetClient {
  public static final String DEFAULT_ENDPOINT = "https://faucet.flop.network";
  public static final String D10_AGENT_CLAIM_PATH = "/v1/testnet/agent-claims";
  public static final String D10_GENESIS =
      "0x918abd58fb16306b30ef3886514cfaebffecb4de43e82b6f8ec4795c43cfd800";

  private static final SecureRandom RNG = new SecureRandom();

  public final String endpoint;
  public final KeyPair signer;
  public final String address;

  public FaucetClient(String endpoint, KeyPair signer, byte[] pub32) {
    this.endpoint =
        (endpoint == null || endpoint.isEmpty() ? DEFAULT_ENDPOINT : endpoint)
            .replaceAll("/+$", "");
    this.signer = signer;
    this.address = network.flop.agent.crypto.SS58.encode(pub32);
  }

  /** The exact UTF-8 text the recipient key signs for a D10 agent claim. */
  public static String claimMessage(String address, String nonce) {
    return "flop-faucet-agent/v1|" + D10_GENESIS + "|" + address + "|" + nonce;
  }

  public static class ChainInfo {
    public String network, genesisHash;
    public boolean asyncClaims;
  }

  public CompletableFuture<ChainInfo> chain() {
    return Http.get(endpoint + "/chain")
        .thenApply(
            r -> {
              if (!r.ok()) throw new IllegalStateException("faucet /chain → HTTP " + r.code);
              JSONObject j = Http.parseJson(r.body);
              ChainInfo c = new ChainInfo();
              c.network = Json.str(j, "network");
              c.genesisHash = Json.str(j, "genesisHash");
              c.asyncClaims = j.optBoolean("asyncClaims", false);
              if (!"testnet".equals(c.network) || !c.genesisHash.toLowerCase().equals(D10_GENESIS))
                throw new IllegalStateException(
                    "expected a Testnet faucet bound to the D10 genesis");
              return c;
            });
  }

  /**
   * epoch ms from a next_free_at value that may be ISO-8601 or epoch-millis text; 0 when
   * unparseable.
   */
  public static long nextFreeMs(String s) {
    try {
      return s.contains("T") ? java.time.Instant.parse(s).toEpochMilli() : Long.parseLong(s);
    } catch (Exception e) {
      return 0;
    }
  }

  public static class Limits {
    public String status; // open | daily_cap_reached | low_balance | warming…
    public Long nextFreeAt; // epoch ms
    public Long retryAfterSeconds;
    public String claimPath;
    public boolean unavailable;
  }

  public CompletableFuture<Limits> limits() {
    return Http.get(endpoint + "/limits")
        .thenApply(
            r -> {
              Limits l = new Limits();
              JSONObject j = Http.tryParseJson(r.body);
              if (j == null) {
                l.unavailable = true;
                return l;
              }
              l.status = j.optString("status", null);
              l.claimPath = j.optString("claim_path", j.optString("claimPath", null));
              Object nf = j.opt("next_free_at");
              if (nf == null) nf = j.opt("nextFreeAt");
              if (nf != null) {
                try {
                  String s = String.valueOf(nf);
                  l.nextFreeAt =
                      s.contains("T")
                              || (s.length() >= 13 && s.chars().allMatch(Character::isDigit))
                          ? (s.contains("T")
                              ? java.time.Instant.parse(s).toEpochMilli()
                              : Long.parseLong(s))
                          : Long.parseLong(s);
                } catch (Exception ignore) {
                }
              }
              Object ra = j.opt("retry_after_seconds");
              if (ra == null) ra = j.opt("retryAfterSeconds");
              if (ra instanceof Number) l.retryAfterSeconds = ((Number) ra).longValue();
              return l;
            });
  }

  public static class ClaimResult {
    public boolean success;
    public String outcome; // accepted | refused | unknown
    public String nonce;
    public long amount; // FLOP granted (whole units)
    public String txHash;
    public Integer status; // HTTP status
    public String
        reason; // daily_cap | agent_daily_cap | faucet_busy | transfer_failed | nonce_reused …
    public String action; // retry_later …
    public Long retryAfterSeconds;
    public String nextFreeAt; // ISO
    public String nextEligibleAt; // ISO (agent_daily_cap)
    public String rayId;
    public String error;
    public String transferStatus; // included | finalized
  }

  /**
   * Submit one claim. Pass the same nonce to reconcile an unknown-outcome claim. Signature: sr25519
   * over the D10 message, hex-encoded.
   */
  public CompletableFuture<ClaimResult> claim(String nonce) {
    if (nonce == null) {
      nonce = Long.toString(System.currentTimeMillis() + RNG.nextInt(1000));
    }
    if (!nonce.matches("^(0|[1-9][0-9]{0,18})$"))
      return CompletableFuture.completedFuture(refused("nonce must be 1-19 decimal digits", nonce));
    final String theNonce = nonce;
    return chain()
        .thenCompose(
            info -> {
              try {
                byte[] msg = claimMessage(address, theNonce).getBytes(StandardCharsets.UTF_8);
                byte[] sig = Sr25519.sign(signer, msg);
                JSONObject body = new JSONObject();
                body.put("address", address);
                body.put("nonce", theNonce);
                body.put("signature", Hex.toHex0x(sig));
                if (info.asyncClaims) body.put("async", true);
                return postClaim(endpoint + D10_AGENT_CLAIM_PATH, body, theNonce, info.asyncClaims);
              } catch (Exception e) {
                return CompletableFuture.completedFuture(
                    refused("signing failed: " + e.getMessage(), theNonce));
              }
            });
  }

  private CompletableFuture<ClaimResult> postClaim(
      String url, JSONObject body, String nonce, boolean async) {
    return Http.postJson(url, body.toString(), null)
        .thenCompose(
            r -> {
              if (r.code == 202 && async) {
                // async claim: poll /status with the receipt
                try {
                  JSONObject pending = Http.parseJson(r.body);
                  String receipt = pending.getString("receipt");
                  return pollStatus(
                      url + "/status", receipt, nonce, System.currentTimeMillis() + 90_000);
                } catch (Exception e) {
                  return CompletableFuture.completedFuture(
                      unknown("invalid async receipt", nonce, 202));
                }
              }
              return CompletableFuture.completedFuture(classify(r, nonce));
            });
  }

  private CompletableFuture<ClaimResult> pollStatus(
      String url, String receipt, String nonce, long deadline) {
    if (System.currentTimeMillis() > deadline)
      return CompletableFuture.completedFuture(unknown("grant still pending", nonce, 202));
    return Http.get(url, java.util.Collections.singletonMap("Authorization", "Bearer " + receipt))
        .thenCompose(
            r -> {
              if (r.code == 503 || r.code == 202) {
                try {
                  Thread.sleep(3000);
                } catch (InterruptedException ie) {
                  Thread.currentThread().interrupt();
                }
                return pollStatus(url, receipt, nonce, deadline);
              }
              return CompletableFuture.completedFuture(classify(r, nonce));
            });
  }

  private ClaimResult classify(Http.HttpResult r, String nonce) {
    ClaimResult c = new ClaimResult();
    c.nonce = nonce;
    c.status = r.code;
    c.rayId = r.rayId;
    boolean html =
        r.body != null && (r.body.trim().startsWith("<") || r.body.contains("<!DOCTYPE"));
    String message =
        html
            ? (r.code == 429 ? "Rate limited (Cloudflare)" : "Gateway returned an HTML error page")
            : r.body;
    if (r.ok()) {
      JSONObject j = Http.tryParseJson(r.body);
      if (j == null || !j.optBoolean("success", false)) {
        c.outcome = "unknown";
        c.error = "faucet returned an incomplete response";
        return c;
      }
      c.success = true;
      c.outcome = "accepted";
      c.amount = j.optLong("amount", 0);
      c.txHash = j.optString("txHash", null);
      c.transferStatus = j.optString("status", null);
      return c;
    }
    JSONObject j = Http.tryParseJson(r.body);
    if (j != null) {
      if (j.has("error")) message = Json.str(j, "error");
      c.reason = j.optString("reason", null);
      c.action = j.optString("action", null);
      if (j.has("retry_after_seconds")) c.retryAfterSeconds = Json.lng(j, "retry_after_seconds");
      if (j.has("retryAfterSeconds")) c.retryAfterSeconds = Json.lng(j, "retryAfterSeconds");
      JSONObject details = j.optJSONObject("details");
      if (details != null) {
        c.nextFreeAt = details.optString("nextFreeAt", null);
        c.nextEligibleAt = details.optString("nextEligibleAt", null);
      }
    }
    boolean ambiguous =
        (r.code >= 500 || r.code == 408)
            && !(c.reason != null
                && ("faucet_busy".equals(c.reason)
                    || "signing_held".equals(c.reason)
                    || "transfer_failed".equals(c.reason)
                    || "transfer_preparation_failed".equals(c.reason)));
    c.outcome = ambiguous ? "unknown" : "refused";
    c.error =
        "Faucet request failed: HTTP "
            + r.code
            + (message != null && !message.isEmpty() ? " - " + message : "");
    return c;
  }

  private ClaimResult refused(String error, String nonce) {
    ClaimResult c = new ClaimResult();
    c.nonce = nonce;
    c.outcome = "refused";
    c.error = error;
    return c;
  }

  private ClaimResult unknown(String error, String nonce, int status) {
    ClaimResult c = new ClaimResult();
    c.nonce = nonce;
    c.outcome = "unknown";
    c.status = status;
    c.error = error;
    return c;
  }
}
