-- ============================================================
-- ml_analysis.lua
-- WAF Method 3 — ML Behavioural Analysis (Sliding Window)
--
-- Called on every HTTP request by nginx (via nginx.conf).
-- Runs BEFORE waf_core.lua, AFTER signature_rules.lua and endpoint_validation.lua.
--
-- What this script does on each request:
--   1. Skip static assets immediately (fonts, images, JS, CSS etc.)
--   2. Record the request in a Redis ZSET with a millisecond timestamp
--   3. Clean ZSET entries older than 60 seconds (sliding window)
--   4. Call Python ml-service POST /predict with the session key
--   5. If anomaly detected → set ngx.ctx.ml_flag = true + log alert
--   6. If normal        → log at INFO level (low noise)
--
-- This script NEVER blocks requests and NEVER modifies ngx.ctx.total_score.
-- Method 3 is detection-only. Only Methods 1 and 2 scores can trigger a block.
-- ============================================================

local redis  = require "resty.redis"
local http   = require "resty.http"
local cjson  = require "cjson"
local ep     = require "endpoint_config"

local M = {}

-- Redis key TTL — session data expires after 30 minutes of inactivity
local SESSION_TTL = 1800

-- Sliding window size in milliseconds (must match app.py WINDOW_MS)
local WINDOW_MS = 60000

-- Python microservice URL — "ml-service" is the Docker container name on waf-net
local ML_SERVICE_URL = "http://ml-service:5000/predict"

-- HTTP timeout for the ml-service call in milliseconds.
-- 500ms gives the ML service enough headroom under concurrent load
-- (e.g. during attack testing when 30+ requests hit simultaneously).
-- If ml-service is unreachable or slow, we log and continue — fail open.
local ML_TIMEOUT_MS = 500

-- Minimum entries in the sliding window before we trust an ML prediction.
-- Training data minimum was 5 requests per window, 25th percentile was 9.5.
-- Live windows with fewer requests produce feature vectors outside the training
-- distribution (artificially high business_action_ratio, unique_endpoints_ratio
-- and inter_request_std_ms) which causes the model to flag normal early-session
-- requests as anomalies. Skip ML scoring until the window is "warm enough" to
-- produce statistically meaningful features. This guard also fires when a user
-- returns from being idle and the previous window's entries have expired.
local MIN_WINDOW_ENTRIES = 12


-- ── Helper: connect to Redis ──────────────────────────────────────────────────
-- Returns a Redis connection object, or nil on failure.
-- "redis" is the Docker container name — resolved by Docker's internal DNS.

local function connect_redis()
    local red = redis:new()
    red:set_timeout(1000)

    local ok, err = red:connect("redis", 6379)
    if not ok then
        ngx.log(ngx.ERR, "[WAF-ML] Redis connection failed: ", err)
        return nil
    end

    return red
end


-- ── M.run: called on every HTTP request ───────────────────────────────────────

function M.run()

    -- ── Step 1: Skip static assets ────────────────────────────────────────────
    -- Static files (JS, CSS, images, fonts) make up the majority of requests
    -- on any page load. Recording them would pollute the session with irrelevant
    -- data and inflate total_requests_in_window unfairly.
    --
    -- is_static_asset() handles the /assets/i18n/ special exception —
    -- those files ARE tracked even though they live under /assets/.

    local path = ngx.var.uri

    if ep.is_static_asset(path) then
        return  -- exit immediately, nothing to record
    end


    -- ── Step 2: Build session key ─────────────────────────────────────────────
    -- IP address only — no JWT parsing needed.
    -- Format: "ip:172.18.0.1"
    -- This becomes part of all Redis keys for this session.

    local client_ip   = ngx.var.remote_addr
    local session_key = "ip:" .. client_ip

    -- Redis key names for this session
    local zset_key    = "session:" .. session_key .. ":requests"
    local counter_key = "session:" .. session_key .. ":counter"
    local flag_key    = "session:" .. session_key .. ":ml_flag"


    -- ── Step 3: Increment counter + record request in ZSET ────────────────────
    -- The ZSET stores every request in the current sliding window.
    -- Each entry has:
    --   score  = current timestamp in milliseconds (used for time-based queries)
    --   member = "{path}|{counter}" (counter makes each member unique)
    --
    -- WHY the counter suffix?
    -- ZSET members must be unique. If the same endpoint is hit twice at slightly
    -- different timestamps, the second ZADD would overwrite the first if the member
    -- string were just the path. The counter ensures each request gets its own entry.

    local red = connect_redis()
    if not red then
        return  -- fail open — WAF continues without ML if Redis is down
    end

    -- INCR is atomic — safe even if multiple workers process requests simultaneously
    local counter = red:incr(counter_key)
    red:expire(counter_key, SESSION_TTL)

    -- Record this request: score = now in ms, member = "path|counter"
    local timestamp_ms = ngx.now() * 1000
    local member       = path .. "|" .. tostring(counter)

    red:zadd(zset_key, timestamp_ms, member)
    red:expire(zset_key, SESSION_TTL)  -- refresh TTL on every request


    -- ── Step 4: Clean entries older than 60 seconds ───────────────────────────
    -- ZREMRANGEBYSCORE removes all entries with score (timestamp) below the cutoff.
    -- This keeps the ZSET as a true 60-second sliding window.
    -- Entries are cleaned on every request so the window stays accurate.

    local cutoff_ms = timestamp_ms - WINDOW_MS
    red:zremrangebyscore(zset_key, 0, cutoff_ms)


    -- ── Step 4b: Warm-up guard ────────────────────────────────────────────────
    -- ZCARD returns the number of entries currently in the sliding window
    -- (after the cleanup above). If the window is too sparse, the feature
    -- vector won't match the training distribution and the model will produce
    -- false positives. Skip the ML call until enough requests have accumulated.

    local window_size = red:zcard(zset_key)

    if window_size < MIN_WINDOW_ENTRIES then
        red:close()
        return
    end


    -- Close Redis connection before making the HTTP call.
    -- We don't want to hold a connection open during the HTTP round-trip.
    red:close()


    -- ── Step 5: Call the Python ML microservice ───────────────────────────────
    -- We send just the session_key — app.py reads the ZSET from Redis itself
    -- and computes all 8 features using features.py.
    --
    -- Timeout is 200ms. If ml-service is slow or down, the request continues
    -- normally without ML — fail open design, WAF never breaks due to ML issues.

    local request_body = cjson.encode({ session_key = session_key })

    local httpc = http.new()
    httpc:set_timeout(ML_TIMEOUT_MS)

    local res, err = httpc:request_uri(ML_SERVICE_URL, {
        method  = "POST",
        body    = request_body,
        headers = { ["Content-Type"] = "application/json" },
    })

    if not res then
        -- ml-service unreachable (not yet started, still loading, network issue)
        ngx.log(ngx.ERR, "[WAF-ML] ML service unreachable: ", tostring(err))
        return  -- continue without ML
    end


    -- ── Step 6: Parse response ────────────────────────────────────────────────
    -- app.py returns JSON: { "anomaly_score": float, "is_anomaly": bool, "features": {...} }
    -- pcall catches JSON parse errors without crashing the request.

    local parse_ok, response = pcall(cjson.decode, res.body)

    if not parse_ok then
        ngx.log(ngx.ERR, "[WAF-ML] Failed to parse ML response: ", res.body)
        return
    end

    -- Extract values from response
    -- response["is_anomaly"] comes back as a Lua boolean (cjson maps JSON bool to Lua bool)
    local is_anomaly   = response["is_anomaly"]   or false
    local score        = response["anomaly_score"] or 0.0
    local features_str = cjson.encode(response["features"] or {})


    -- ── Step 7: Act on prediction result ─────────────────────────────────────

    if is_anomaly then

        -- Set ml_flag in ngx.ctx so waf_core.lua logs the detection this request
        ngx.ctx.ml_flag = true

        -- Also write the score to Redis so it persists across requests (30s TTL).
        -- Future enhancement: admin dashboard could read this for real-time alerts.
        local red2 = connect_redis()
        if red2 then
            red2:set(flag_key, tostring(score))
            red2:expire(flag_key, 30)
            red2:close()
        end

        -- Log the full alert line with session key, score, and all 8 features
        ngx.log(ngx.WARN,
            "[WAF-ML] ANOMALY DETECTED"
            .. " | session_key=" .. session_key
            .. " | score="       .. string.format("%.6f", score)
            .. " | is_anomaly=true"
            .. " | features="    .. features_str
        )

    else

        -- Normal session — log at INFO level so it does not clutter logs
        -- (requires error_log level set to "info" in nginx.conf to appear)
        ngx.log(ngx.INFO,
            "[WAF-ML] normal"
            .. " | session_key=" .. session_key
            .. " | score="       .. string.format("%.6f", score)
            .. " | is_anomaly=false"
            .. " | features="    .. features_str
        )

    end

end

return M
