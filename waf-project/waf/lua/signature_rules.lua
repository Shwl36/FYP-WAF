-- ============================================================
-- signature_rules.lua
-- WAF Method 1 — Signature-based SQLi and XSS detection
--
-- This script is a Lua module. It does NOT make any block/allow
-- decision on its own. It only detects patterns and writes the
-- score into ngx.ctx so waf_core.lua can decide later.
--
-- Flow:
--   1. Read and normalize the request input
--   2. Identify which endpoint was hit
--   3. Select the correct patterns for that endpoint
--   4. Run each pattern against the input
--   5. Log every match
--   6. Write score and matches into ngx.ctx
-- ============================================================

-- local M = {} creates an empty Lua table called M.
-- We attach our run() function to it and return M at the bottom.
-- This is the standard Lua module pattern — it lets nginx.conf
-- call require("signature_rules").run() to execute this script.
local M = {}

function M.run()

    -- ── STEP 1: Read and normalize the request input ──────────────────────
    -- We must call read_body() first so Lua can access POST body data.
    -- Without this line, get_body_data() always returns nil.
    ngx.req.read_body()

    -- request_uri = full URL including query string e.g. /search?q=apple
    local raw_uri   = ngx.var.request_uri or ""

    -- get_body_data() = POST body e.g. {"email":"x","password":"y"}
    -- Returns nil if there is no body, so we default to empty string ""
    local raw_body  = ngx.req.get_body_data() or ""

    -- Combine URI and body so we scan both in one pass
    local raw_input = raw_uri .. " " .. raw_body

    -- ngx.unescape_uri turns %27 → ' and %3C → < (URL decoding)
    -- string.lower turns SELECT → select (lowercase everything)
    -- Together these prevent simple bypasses like %53ELECT or SeLeCt
    local normalized_input = string.lower(ngx.unescape_uri(raw_input))

    -- ngx.var.uri = just the path, no query string e.g. /rest/user/login
    local endpoint = ngx.var.uri


    -- ── STEP 2: Define all signature patterns ─────────────────────────────
    -- Each pattern is a table with 3 fields:
    --   name  = label used in log output
    --   regex = PCRE regex matched against the normalized input
    --   score = anomaly points added if this pattern fires
    --
    -- Severity levels follow OWASP CRS RESPONSE-949:
    --   CRITICAL = 5,  WARNING = 3,  NOTICE = 2

    local sqli_patterns = {
        {
            name  = "quote_injection",
            -- [=[ ]=] is a level-1 Lua long string — needed here because
            -- the original regex contained ] which would confuse a normal [[ ]] string.
            -- Changed from ['"] to ['] — double quote is normal JSON syntax and
            -- always present in JSON bodies, causing false positives. Single quote
            -- is the real SQL injection character — normal JSON never contains it.
            regex = [=[']=],        -- matches ' only — single quote is the primary SQLi entry point
            score = 2,             -- NOTICE: also appears in normal text
        },
        {
            name  = "sql_keywords",
            regex = [[\b(select|insert|update|delete|drop|create|from|where|union)\b]],
            score = 2,             -- NOTICE: SQL words, could be in normal content
        },
        {
            name  = "information_schema",
            regex = [[information_schema]],  -- used to enumerate DB tables
            score = 5,             -- CRITICAL: almost never legitimate in user input
        },
        {
            name  = "comment_injection",
            regex = [[(--|#|/\*)]],  -- SQL comment sequences that truncate queries
            score = 3,             -- WARNING: uncommon in normal input
        },
    }

    local xss_patterns = {
        {
            name  = "html_tag",
            regex = [[<\s*\w+]],   -- any opening HTML tag e.g. <div, <img, <b
            score = 2,             -- NOTICE: could appear in review text
        },
        {
            name  = "script_keyword",
            regex = [[<\s*script]], -- specifically <script — strong XSS signal
            score = 5,             -- CRITICAL
        },
        {
            name  = "event_handler",
            regex = [[\bon\w+\s*=]], -- onclick=, onerror=, onmouseover= etc.
            score = 3,             -- WARNING
        },
        {
            name  = "javascript_uri",
            regex = [[javascript\s*:]], -- javascript: in href or src attributes
            score = 5,             -- CRITICAL
        },
    }


    -- ── STEP 3: Select patterns based on which endpoint was hit ───────────
    -- This is the endpoint-aware scoping that reduces false positives.
    -- /rest/user/login  → SQLi auth bypass patterns only (no XSS, no SQL keywords)
    -- other endpoints   → full SQLi + full XSS scan
    -- unknown endpoint  → skip all checks, forward immediately

    local patterns_to_run = {}

    if endpoint == "/rest/user/login" then
        -- Login only needs to catch auth bypass attempts:
        -- quote injection (to break out of the SQL string)
        -- comment injection (to comment out the password check)
        table.insert(patterns_to_run, sqli_patterns[1])  -- quote_injection
        table.insert(patterns_to_run, sqli_patterns[4])  -- comment_injection

    elseif endpoint == "/rest/products/search"
        or endpoint == "/api/Users/"
        or endpoint == "/api/Addresss/"
        or endpoint == "/api/Cards/"
        or ngx.re.find(endpoint, [[^/rest/products/[^/]+/reviews$]], "jo") then
        -- These endpoints accept free-text input so full scan is needed
        -- [^/]+ in the regex means "one or more characters that are not /"
        -- this matches any product ID like /rest/products/1/reviews
        for _, p in ipairs(sqli_patterns) do
            table.insert(patterns_to_run, p)
        end
        for _, p in ipairs(xss_patterns) do
            table.insert(patterns_to_run, p)
        end

    elseif ngx.re.find(endpoint, [[^/rest/basket/[^/]+/checkout/?$]], "jo") then
        -- Checkout endpoint — full SQLi + XSS scan
        -- Body contains couponData, paymentId, addressId — free-text fields could carry payloads
        for _, p in ipairs(sqli_patterns) do
            table.insert(patterns_to_run, p)
        end
        for _, p in ipairs(xss_patterns) do
            table.insert(patterns_to_run, p)
        end

    elseif ngx.re.find(endpoint, [[^/rest/basket/[^/]+/coupon/[^/]+$]], "jo") then
        -- Coupon endpoint — SQLi only, no XSS
        -- Main attack: SQL injection to bypass coupon validation
        -- Coupon code is in the URL so the URI is scanned
        for _, p in ipairs(sqli_patterns) do
            table.insert(patterns_to_run, p)
        end
    end

    -- If the endpoint is not in scope, stop here and forward the request
    if #patterns_to_run == 0 then
        return
    end


    -- ── STEP 4: Run each selected pattern against the normalized input ─────
    -- Rules:
    --   Each pattern scores only ONCE per request, even if it matches many times
    --   Scores from all matched patterns accumulate into total_score

    local total_score  = 0   -- running score for THIS script only
    local matched_list = {}  -- list of patterns that fired this request

    for _, pattern in ipairs(patterns_to_run) do
        -- ngx.re.find returns the start position (a number) if found, nil if not
        -- flags: "i" = case insensitive, "j" = PCRE JIT speed boost, "o" = cache compiled regex
        local match_start = ngx.re.find(normalized_input, pattern.regex, "ijo")

        if match_start then
            total_score = total_score + pattern.score
            table.insert(matched_list, { name = pattern.name, score = pattern.score })
        end
    end


    -- ── STEP 5: Log every pattern that matched ────────────────────────────
    -- We log even if the score is below the threshold — useful for analysis.
    -- Prefix [WAF-SIG] identifies this as a signature rule log entry.
    local client_ip = ngx.var.remote_addr  -- IP address of the client
    local timestamp = ngx.localtime()      -- current server time

    for _, matched in ipairs(matched_list) do
        ngx.log(ngx.WARN,
            "[WAF-SIG]"
            .. " time="          .. timestamp
            .. " ip="            .. client_ip
            .. " endpoint="      .. endpoint
            .. " pattern="       .. matched.name
            .. " score=+"        .. matched.score
            .. " running_total=" .. total_score
        )
    end


    -- ── STEP 6: Write results into ngx.ctx for waf_core.lua to use ────────
    -- ngx.ctx is a Lua table that is shared across ALL scripts in one request.
    -- signature_rules.lua writes here → waf_core.lua reads from here.
    -- (ngx.ctx.total_score or 0) safely handles the case where no previous
    -- script has written to it yet (it would be nil, and nil + number crashes).

    ngx.ctx.total_score = (ngx.ctx.total_score or 0) + total_score

    -- matched_logs holds all matches across ALL methods for the final summary log
    ngx.ctx.matched_logs = ngx.ctx.matched_logs or {}
    for _, matched in ipairs(matched_list) do
        table.insert(ngx.ctx.matched_logs, {
            source   = "SIG",          -- identifies this came from signature_rules.lua
            name     = matched.name,
            score    = matched.score,
            endpoint = endpoint,
        })
    end

end

-- Return the module table so require("signature_rules") works
return M
