"""
app.py
------
Flask ML microservice for Method 3 behavioural analysis.

On each prediction request:
  1. Receives a session key from ml_analysis.lua
  2. Reads the last 60 seconds of requests from the Redis ZSET for that session
  3. Computes 8 behavioural features using features.py (single source of truth)
  4. Scales features with the saved StandardScaler
  5. Runs Isolation Forest prediction
  6. Returns anomaly score, is_anomaly flag, and full feature breakdown

POST /predict
  Input:  { "session_key": "ip:172.18.0.1" }
  Output: { "anomaly_score": float, "is_anomaly": bool, "features": {...} }

GET /health
  Output: { "status": "ok", "model_loaded": bool, "redis_connected": bool }

Runs inside Docker on port 5000, only reachable on waf-net.
The WAF calls: POST http://ml-service:5000/predict
"""

import os
import time
import joblib
import pandas as pd
import redis as redis_lib
from flask import Flask, request, jsonify

import features as feat

# ── Configuration ──────────────────────────────────────────────────────────────
MODEL_PATH  = os.path.join(os.path.dirname(__file__), "model", "isolation_forest.pkl")
SCALER_PATH = os.path.join(os.path.dirname(__file__), "model", "scaler.pkl")

# Redis host is "redis" — Docker resolves this container name on waf-net
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))

# Sliding window size — must match ZREMRANGEBYSCORE in ml_analysis.lua
WINDOW_MS = 60000  # 60 seconds in milliseconds

app = Flask(__name__)


# ── Load model and scaler on startup ──────────────────────────────────────────
# joblib.load() reads the .pkl files into memory once at startup.
# If the files are missing (model not trained yet), we log a warning and
# set both to None. The /predict endpoint handles None gracefully.

model  = None
scaler = None

if os.path.isfile(MODEL_PATH) and os.path.isfile(SCALER_PATH):
    model  = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    print(f"[OK] Model loaded  : {MODEL_PATH}")
    print(f"[OK] Scaler loaded : {SCALER_PATH}")
else:
    print(f"[WARN] Model or scaler file not found.")
    print(f"       Expected: {MODEL_PATH}")
    print(f"       Expected: {SCALER_PATH}")
    print(f"       Running in standby mode — /predict returns is_anomaly=false until model is trained.")


# ── Helper: connect to Redis ───────────────────────────────────────────────────
# Creates a fresh Redis connection on each call.
# Returns the connection object, or None if Redis is unreachable.
# decode_responses=True means values come back as strings, not raw bytes.

def connect_redis():
    try:
        r = redis_lib.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            decode_responses=True
        )
        r.ping()  # raises exception if Redis is not reachable
        return r
    except Exception as e:
        print(f"[WARN] Redis connection failed: {e}")
        return None


# ── POST /predict ──────────────────────────────────────────────────────────────
# Called by ml_analysis.lua on every non-static request with a 200ms timeout.
# Reads the session's sliding window from Redis, computes features, predicts.

@app.route("/predict", methods=["POST"])
def predict():

    # ── Step 1: Parse request ─────────────────────────────────────────────────
    data = request.get_json()

    if not data or "session_key" not in data:
        return jsonify({"error": "Missing session_key in request body"}), 400

    session_key = data["session_key"]

    # ── Step 2: Return safe default if model not loaded yet ───────────────────
    # This happens when the container starts but train.py has not been run yet.
    # ml_analysis.lua treats is_anomaly=false as "no anomaly detected" and
    # continues normally — WAF keeps running without ML during this phase.
    if model is None or scaler is None:
        return jsonify({
            "anomaly_score": 0.0,
            "is_anomaly":    False,
            "note":          "model not loaded — run train.py first",
        })

    try:

        # ── Step 3: Connect to Redis ──────────────────────────────────────────
        r = connect_redis()
        if r is None:
            return jsonify({
                "anomaly_score": 0.0,
                "is_anomaly":    False,
                "error":         "Redis unavailable",
            })

        # ── Step 4: Read last 60 seconds of requests from ZSET ───────────────
        # ZSET key format: session:{session_key}:requests
        # Score = timestamp in milliseconds
        # We query from (now - 60000ms) to now to get the sliding window.
        #
        # zrangebyscore with withscores=True returns:
        #   [ (member, score), (member, score), ... ]
        # where member = "{endpoint}|{counter}" and score = timestamp_ms

        now_ms   = time.time() * 1000
        from_ms  = now_ms - WINDOW_MS
        zset_key = f"session:{session_key}:requests"

        entries = r.zrangebyscore(zset_key, from_ms, now_ms, withscores=True)

        # ── Step 5: Parse ZSET entries into (timestamp_ms, path) tuples ───────
        # The counter suffix after "|" was added by ml_analysis.lua to make
        # ZSET members unique. We strip it here — features.py only needs paths.

        session_data = []
        for member, score in entries:
            path = member.split("|")[0]  # "/rest/products/search|42" → "/rest/products/search"
            session_data.append((float(score), path))

        # Sort by timestamp ascending — should already be sorted by ZSET score,
        # but we ensure it for calculate_entropy and timing calculations
        session_data.sort(key=lambda x: x[0])

        # ── Step 6: Compute 8 features (single source of truth) ───────────────
        # features.py is the ONLY place feature math lives.
        # extract_features returns a dict with all 8 feature values.
        # features_to_array converts it to an ordered list for sklearn.

        feature_dict  = feat.extract_features(session_data)
        feature_array = feat.features_to_array(feature_dict)

        # ── Step 7: Scale features ─────────────────────────────────────────────
        # scaler.transform() applies the StandardScaler saved during training.
        # This uses the mean and std from training data — NOT refitted here.
        # We use a DataFrame with named columns to avoid sklearn warnings.

        features_df     = pd.DataFrame([feature_array], columns=feat.FEATURE_ORDER)
        features_scaled = scaler.transform(features_df)

        # ── Step 8: Run Isolation Forest prediction ───────────────────────────
        # model.predict() returns an array of [ 1 ] or [ -1 ]
        # sklearn convention:   1 = normal (inlier),  -1 = anomaly (outlier)
        # WAF convention: is_anomaly=False = normal,  is_anomaly=True = anomaly
        #
        # score_samples() returns the raw anomaly score — more negative = more anomalous.
        # Useful for logging and understanding how unusual the session looks.

        sklearn_result = model.predict(features_scaled)[0]
        anomaly_score  = float(model.score_samples(features_scaled)[0])
        is_anomaly     = (sklearn_result == -1)

        # ── Step 9: Return result ─────────────────────────────────────────────
        # ml_analysis.lua uses is_anomaly to decide whether to log a [WAF-ML] ALERT.
        # The full features dict is included so the Lua script can log all values.

        return jsonify({
            "anomaly_score": round(anomaly_score, 6),
            "is_anomaly":    bool(is_anomaly),
            "features":      feature_dict,
        })

    except Exception as e:
        # Any unexpected error — return safe default so WAF keeps running.
        # The error message is included for debugging in ml-service logs.
        print(f"[ERROR] Prediction failed: {e}")
        return jsonify({
            "anomaly_score": 0.0,
            "is_anomaly":    False,
            "error":         str(e),
        })


# ── GET /health ────────────────────────────────────────────────────────────────
# Health check endpoint. Returns model status and Redis connectivity.
# ml_analysis.lua does not call this — it is for manual debugging only.

@app.route("/health", methods=["GET"])
def health():
    r = connect_redis()
    return jsonify({
        "status":          "ok",
        "model_loaded":    model is not None and scaler is not None,
        "redis_connected": r is not None,
    })


# ── Main ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("[OK] Starting ML microservice on port 5000...")
    # host="0.0.0.0" makes Flask listen on all interfaces inside the container.
    # Without this, Flask only listens on 127.0.0.1 and the WAF container
    # cannot reach it across the waf-net bridge network.
    app.run(host="0.0.0.0", port=5000)
