package network.flop.agent.net;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * org.json getters throw checked JSONException on Android, which does not fit CompletableFuture
 * lambdas — these bridges turn the checked failure into an unchecked IllegalStateException so a bad
 * payload simply fails the future. Overloads cover both JSONObject (by key) and JSONArray (by
 * index).
 */
public final class Json {
  private Json() {}

  private static IllegalStateException re(JSONException e) {
    return new IllegalStateException("bad json payload", e);
  }

  public static String str(JSONObject o, String k) {
    try {
      return o.getString(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static String str(JSONArray a, int i) {
    try {
      return a.getString(i);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static long lng(JSONObject o, String k) {
    try {
      return o.getLong(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static long lng(JSONArray a, int i) {
    try {
      return a.getLong(i);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static int intv(JSONObject o, String k) {
    try {
      return o.getInt(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static int intv(JSONArray a, int i) {
    try {
      return a.getInt(i);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static double dbl(JSONObject o, String k) {
    try {
      return o.getDouble(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static double dbl(JSONArray a, int i) {
    try {
      return a.getDouble(i);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static boolean bool(JSONObject o, String k) {
    try {
      return o.getBoolean(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static boolean bool(JSONArray a, int i) {
    try {
      return a.getBoolean(i);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static JSONObject obj(JSONObject o, String k) {
    try {
      return o.getJSONObject(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static JSONObject obj(JSONArray a, int i) {
    try {
      return a.getJSONObject(i);
    } catch (JSONException e) {
      throw re(e);
    }
  }

  public static JSONArray arr(JSONObject o, String k) {
    try {
      return o.getJSONArray(k);
    } catch (JSONException e) {
      throw re(e);
    }
  }
}
