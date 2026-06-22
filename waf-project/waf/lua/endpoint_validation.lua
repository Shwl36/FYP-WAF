-- ============================================================
-- endpoint_validation.lua
-- WAF Method 2 — Endpoint-aware positive validation
--
-- Inspired by OWASP CRS REQUEST-911 (method enforcement)
-- and REQUEST-920 (protocol enforcement).
--
-- This script checks that each request is correctly structured
-- for its specific endpoint. It does NOT block on its own —
-- it writes violations into ngx.ctx for waf_core.lua to decide.
--
-- What it checks per endpoint:
--   1. HTTP method   — wrong method = CRITICAL (score 5)
--   2. Content-Type  — POST/PUT without application/json = WARNING (score 3)
--   3. Authorization — protected endpoints without auth header = CRITICAL (score 5)
--
-- Flow:
--   1. Read HTTP method and URI from the request
--   2. Check if URI matches any rule (endpoint in scope?)
--   3. If URI matched but method is wrong → wrong_method violation
--   4. If URI and method both match → check Content-Type and Authorization
--   5. Log every violation
--   6. Write score and violations into ngx.ctx
-- ============================================================

local M = {}

function M.run()

    -- ── STEP 1: Read the request method and URI ───────────────────────────
    -- request_method = GET, POST, PUT, DELETE etc.
    -- uri = path only, no query string e.g. /rest/user/login
    local method = ngx.var.request_method
    local uri    = ngx.var.uri


    -- ── STEP 1b: HTTP Method Override detection ───────────────────────────
    -- Attackers use method override techniques to bypass endpoint method checks.
    -- By sending X-HTTP-Method-Override: DELETE with a GET request, they can
    -- trick servers that honour this header into executing a different method
    -- than what the WAF validated.
    --
    -- Three common vectors:
    --   X-HTTP-Method-Override header (used by some REST frameworks)
    --   X-Method-Override header (used by others)
    --   _method query parameter (common in form-based POST tunnelling)
    --
    -- This check runs BEFORE endpoint matching so it fires on any URI,
    -- not just endpoints in our known ruleset.

    local x_http_method_override = ngx.var.http_x_http_method_override or ""
    local x_method_override      = ngx.var.http_x_method_override       or ""
    local query_string           = ngx.var.query_string                  or ""

    if x_http_method_override ~= ""
        or x_method_override ~= ""
        or ngx.re.find(query_string, [[_method]], "jo")
    then
        local mo_ip        = ngx.var.remote_addr
        local mo_timestamp = ngx.localtime()
        local mo_score     = 5

        ngx.log(ngx.WARN,
            "[WAF-EP]"
            .. " time="          .. mo_timestamp
            .. " ip="            .. mo_ip
            .. " endpoint="      .. uri
            .. " method="        .. method
            .. " violation=method_override_attempt"
            .. " score=+"        .. mo_score
            .. " running_total=" .. ((ngx.ctx.total_score or 0) + mo_score)
            .. " msg=HTTP Method Override attempt detected"
        )

        ngx.ctx.total_score  = (ngx.ctx.total_score or 0) + mo_score
        ngx.ctx.matched_logs = ngx.ctx.matched_logs or {}
        table.insert(ngx.ctx.matched_logs, {
            source   = "EP",
            name     = "method_override_attempt",
            score    = mo_score,
            endpoint = uri,
        })
    end


    -- ── STEP 2: Define the endpoint rules table ───────────────────────────
    -- Each rule describes one allowed (URI, method) combination.
    -- Fields:
    --   pattern   = Lua PCRE regex to match the URI path
    --               [^/]+ means "one or more characters that are not a slash"
    --               used to match dynamic segments like :id in /rest/basket/:id
    --   method    = the ONE allowed HTTP method for this pattern
    --   need_ct   = true if Content-Type: application/json is required
    --   need_auth = true if Authorization header must be present
    --
    -- For endpoints that support multiple methods (e.g. GET and PUT reviews),
    -- we add TWO separate rules — one per method.

    local endpoint_rules = {
        {
            pattern   = "^/rest/user/login$",
            method    = "POST",
            need_ct   = true,   -- login sends JSON body
            need_auth = false,  -- no token needed to log in
        },
        {
            pattern   = "^/rest/products/search$",
            method    = "GET",
            need_ct   = false,  -- GET has no body
            need_auth = false,
        },
        {
            pattern   = "^/rest/products/[^/]+/reviews$",
            method    = "GET",
            need_ct   = false,
            need_auth = false,
        },
        {
            pattern   = "^/rest/products/[^/]+/reviews$",
            method    = "PUT",
            need_ct   = true,   -- submitting a review sends JSON body
            need_auth = true,   -- submitting a review requires authentication
        },
        {
            pattern   = "^/api/Users/?$",
            method    = "POST",
            need_ct   = true,   -- registration sends JSON body
            need_auth = false,
        },
        {
            pattern   = "^/api/Users/?$",
            method    = "GET",
            need_ct   = false,
            need_auth = true,   -- listing users requires authentication
        },
        {
            pattern   = "^/rest/basket/[^/]+$",
            method    = "GET",
            need_ct   = false,
            need_auth = true,   -- viewing a basket requires authentication
        },
        {
            pattern   = "^/api/BasketItems/[^/]+$",
            method    = "GET",
            need_ct   = false,
            need_auth = true,   -- viewing a basket item requires authentication
        },
        {
            pattern   = "^/api/BasketItems/[^/]+$",
            method    = "PUT",
            need_ct   = true,   -- updating quantity sends JSON body
            need_auth = true,   -- updating a basket item requires authentication
        },
        {
            pattern   = "^/api/BasketItems/[^/]+$",
            method    = "DELETE",
            need_ct   = false,
            need_auth = true,   -- deleting a basket item requires authentication
        },
        {
            pattern   = "^/rest/basket/[^/]+/coupon/[^/]+$",
            method    = "PUT",
            need_ct   = false,  -- coupon code is in the URL, no body needed
            need_auth = true,   -- applying a coupon requires authentication
        },
        {
            pattern   = "^/rest/basket/[^/]+/checkout/?$",
            method    = "POST",
            need_ct   = true,   -- checkout sends JSON body
            need_auth = true,   -- checkout requires authentication
        },
        {
            pattern   = "^/api/Addresss/?$",
            method    = "GET",
            need_ct   = false,
            need_auth = true,   -- listing addresses requires authentication
        },
        {
            pattern   = "^/api/Addresss/?$",
            method    = "POST",
            need_ct   = true,   -- saving address sends JSON body
            need_auth = true,   -- saving an address requires authentication
        },
        {
            pattern   = "^/api/Cards/?$",
            method    = "GET",
            need_ct   = false,
            need_auth = true,   -- listing cards requires authentication
        },
        {
            pattern   = "^/api/Cards/?$",
            method    = "POST",
            need_ct   = true,   -- saving card sends JSON body
            need_auth = true,   -- saving a card requires authentication
        },
    }


    -- ── STEP 3: Check if the URI matches any rule ─────────────────────────
    -- We loop through ALL rules and collect every rule whose URI pattern
    -- matches the incoming URI (ignoring method for now).
    -- If NO rule matches → this endpoint is not in scope → skip all checks.

    local uri_matched_rules = {}

    for _, rule in ipairs(endpoint_rules) do
        -- ngx.re.find returns a number (position) if found, nil if not
        -- "jo" flags: j = PCRE JIT, o = cache compiled regex
        if ngx.re.find(uri, rule.pattern, "jo") then
            table.insert(uri_matched_rules, rule)
        end
    end

    -- URI did not match any known endpoint → not in our scope → skip
    if #uri_matched_rules == 0 then
        return
    end


    -- ── STEP 4: Check if the HTTP method matches any URI-matched rule ──────
    -- From the rules that matched the URI, find one where the method also matches.
    -- If none found → the client used the wrong HTTP method for this endpoint.

    local method_matched_rule = nil

    for _, rule in ipairs(uri_matched_rules) do
        if method == rule.method then
            method_matched_rule = rule
            break  -- found the correct rule, stop searching
        end
    end

    -- Prepare variables for scoring and logging
    local local_score = 0   -- score accumulated by THIS script only
    local violations  = {}  -- list of violations found this request
    local client_ip   = ngx.var.remote_addr
    local timestamp   = ngx.localtime()


    -- ── STEP 5: Run the validation checks ─────────────────────────────────
    if not method_matched_rule then
        -- URI matched a known endpoint but method is wrong
        -- e.g. sending GET to /rest/user/login (only POST is allowed)
        -- Score: CRITICAL (5) — this alone reaches the blocking threshold
        local_score = local_score + 5
        table.insert(violations, { name = "wrong_method", score = 5 })

    else
        -- Method is correct — now check Content-Type and Authorization

        -- ngx.var.http_<header_name> reads any HTTP header from the request
        -- http_content_type reads the Content-Type header
        -- http_authorization reads the Authorization header
        local content_type = ngx.var.http_content_type  or ""
        local auth_header  = ngx.var.http_authorization or ""

        -- Content-Type check — only runs if this endpoint requires a JSON body
        if method_matched_rule.need_ct then
            local ct_ok = ngx.re.find(content_type, [[application/json]], "ijo")
            if not ct_ok then
                -- Missing or wrong Content-Type — score WARNING (3)
                -- Score 3 alone does not block — needs to combine with another violation
                local_score = local_score + 3
                table.insert(violations, { name = "missing_content_type", score = 3 })
            end
        end

        -- Authorization check — only runs if this endpoint requires auth
        if method_matched_rule.need_auth then
            if auth_header == "" then
                -- No Authorization header — score CRITICAL (5)
                -- This alone reaches the blocking threshold
                local_score = local_score + 5
                table.insert(violations, { name = "missing_authorization", score = 5 })
            end
        end
    end


    -- ── STEP 6: Log every violation ───────────────────────────────────────
    -- Prefix [WAF-EP] identifies this as an endpoint validation log entry.
    -- running_total shows the combined score from Method 1 + this violation.
    for _, v in ipairs(violations) do
        ngx.log(ngx.WARN,
            "[WAF-EP]"
            .. " time="          .. timestamp
            .. " ip="            .. client_ip
            .. " endpoint="      .. uri
            .. " method="        .. method
            .. " violation="     .. v.name
            .. " score=+"        .. v.score
            .. " running_total=" .. ((ngx.ctx.total_score or 0) + local_score)
        )
    end


    -- ── STEP 7: Write results into ngx.ctx for waf_core.lua to use ────────
    -- Add this script's score to the shared total (same table as signature_rules.lua)
    ngx.ctx.total_score = (ngx.ctx.total_score or 0) + local_score

    -- Append violations to the shared log list for the final summary
    ngx.ctx.matched_logs = ngx.ctx.matched_logs or {}
    for _, v in ipairs(violations) do
        table.insert(ngx.ctx.matched_logs, {
            source   = "EP",        -- identifies this came from endpoint_validation.lua
            name     = v.name,
            score    = v.score,
            endpoint = uri,
        })
    end

end

-- Return the module table so require("endpoint_validation") works
return M
