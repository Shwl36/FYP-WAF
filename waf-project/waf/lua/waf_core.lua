-- ============================================================
-- waf_core.lua
-- WAF Final Decision Maker
--
-- This script is the LAST script to run on every request.
-- It does NOT detect anything on its own.
-- It reads the combined score that signature_rules.lua and
-- endpoint_validation.lua wrote into ngx.ctx, then decides
-- whether to block or forward the request based on:
--   - the total anomaly score (threshold = 5)
--   - the WAF operating mode stored in Redis (blocking/logging)
--
-- Flow:
--   1. Read total_score and matched_logs from ngx.ctx
--   2. Connect to Redis and read waf:mode
--   3. Print a summary log of all matched patterns
--   4. If score >= 5 AND mode is blocking → return 403 and stop
--   5. If score >= 5 AND mode is logging  → log alert, forward
--   6. If score < 5                        → forward silently
-- ============================================================

-- Load the Redis library (built into OpenResty)
local redis = require "resty.redis"

local M = {}

function M.run()

    -- ── STEP 1: Read results from ngx.ctx ────────────────────────────────
    -- ngx.ctx is a Lua table shared across all scripts within one request.
    -- signature_rules.lua and endpoint_validation.lua wrote total_score.
    -- ml_features.lua wrote ml_flag if it detected an anomaly.
    --
    -- "or 0", "or {}", "or false" handle the case where no previous script
    -- wrote anything (meaning no endpoints were in scope and ctx was never set).
    local total_score  = ngx.ctx.total_score  or 0
    local matched_logs = ngx.ctx.matched_logs or {}
    local ml_flag      = ngx.ctx.ml_flag      or false

    -- Get the client IP and endpoint path for logging
    local client_ip = ngx.var.remote_addr
    local endpoint  = ngx.var.uri


    -- ── STEP 2: Read WAF mode from Redis ──────────────────────────────────
    -- Redis stores the current operating mode under the key "waf:mode".
    -- Value "blocking" → block requests that exceed the threshold.
    -- Value "logging"  → only log, always forward (safe default).
    -- If Redis is unreachable, we fall back to "logging" so the WAF
    -- never accidentally blocks traffic due to a Redis failure.

    local red = redis:new()
    red:set_timeout(1000)  -- 1 second timeout — don't slow down requests

    -- red:connect returns 1 (truthy) on success, nil on failure
    local connect_ok = red:connect("redis", 6379)

    local waf_mode = "logging"  -- safe default

    if connect_ok then
        -- red:get returns the value string, or ngx.null if key doesn't exist
        local mode_value = red:get("waf:mode")
        if mode_value and mode_value ~= ngx.null then
            waf_mode = mode_value
        end
        red:close()  -- release the connection back
    end


    -- ── STEP 3: Print summary log of all matched patterns ─────────────────
    -- This gives a single consolidated view of everything that fired
    -- across Method 1 (SIG) and Method 2 (EP) for this request.
    -- Prefix [WAF-CORE] identifies this as the final decision log.

    for _, entry in ipairs(matched_logs) do
        ngx.log(ngx.WARN,
            "[WAF-CORE] summary"
            .. " source="   .. entry.source    -- "SIG" or "EP"
            .. " pattern="  .. entry.name      -- e.g. "sql_keywords" or "wrong_method"
            .. " score=+"   .. entry.score
            .. " endpoint=" .. entry.endpoint
        )
    end


    -- ── STEP 4 & 5: Make the final block or log decision ──────────────────
    -- Threshold = 5 (follows OWASP CRS RESPONSE-949)
    -- Only act if the combined score from all methods reached the threshold.

    if total_score >= 5 then

        if waf_mode == "blocking" then
            -- Score exceeded threshold AND WAF is in blocking mode
            -- → Reject the request with HTTP 403 Forbidden
            -- → ngx.exit(403) stops execution — request never reaches Juice Shop
            ngx.log(ngx.WARN,
                "[WAF-CORE] BLOCKED"
                .. " ip="       .. client_ip
                .. " endpoint=" .. endpoint
                .. " total="    .. total_score
                .. " mode="     .. waf_mode
            )
            ngx.status = 403
            ngx.header["Content-Type"] = "text/plain"
            ngx.say("403 Forbidden - Request blocked by WAF")
            ngx.exit(403)  -- stops the request here, nothing below this runs

        else
            -- Score exceeded threshold BUT WAF is in logging mode
            -- → Log the alert but forward the request to Juice Shop anyway
            -- Useful during testing to see what would be blocked without
            -- actually blocking anything
            ngx.log(ngx.WARN,
                "[WAF-CORE] ALERT (log-only, forwarding)"
                .. " ip="       .. client_ip
                .. " endpoint=" .. endpoint
                .. " total="    .. total_score
                .. " mode="     .. waf_mode
            )
        end

    end


    -- ── STEP 6: Check ML flag from Method 3 ──────────────────────────────
    -- ml_flag is set to true by ml_features.lua when the timer callback
    -- receives prediction = 1 (anomaly) from the Python microservice.
    --
    -- Method 3 is DETECTION ONLY — it NEVER blocks, regardless of WAF mode.
    -- Only Methods 1 and 2 anomaly scores can trigger a block.
    -- Reason: the FYP report positions Method 3 as behavioural detection,
    -- not enforcement. Blocking on ML alone risks false positives from a
    -- model trained on limited self-generated data.

    if ml_flag then
        ngx.log(ngx.WARN,
            "[WAF-CORE] BUSINESS LOGIC ABUSE DETECTED by ML"
            .. " | ip="       .. client_ip
            .. " | endpoint=" .. endpoint
            .. " | logged only, request forwarded"
        )
    end

    -- If we reach here, the request is forwarded to Juice Shop normally
    -- (score < 5, or WAF is in logging mode, or only ml_flag was set)

end

-- Return the module table so require("waf_core") works
return M
