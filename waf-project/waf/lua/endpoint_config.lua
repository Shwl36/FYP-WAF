-- ============================================================
-- endpoint_config.lua
-- Endpoint Classification for Method 3 ML Analysis
--
-- Defines three lists of endpoint patterns:
--   BUSINESS_ENDPOINTS  -- the 5 attack target endpoints
--   BROWSE_ENDPOINTS    -- normal product browsing activity
--   SKIP_PATTERNS       -- static assets to ignore completely
--
-- Also exports three helper functions:
--   is_business_endpoint(path)
--   is_browse_endpoint(path)
--   is_static_asset(path)
--
-- These functions are called by ml_analysis.lua on every request.
--
-- IMPORTANT: All patterns here use Lua pattern syntax, NOT regex.
-- Key differences from regex:
--   %d  = one digit          (regex: \d)
--   %d+ = one or more digits (regex: \d+)
--   %.  = literal dot        (regex: \.)
--   .+  = one or more of any character (same as regex)
--   ^   = start of string    (same as regex)
--   $   = end of string      (same as regex)
--   /?  = optional slash     (same as regex)
-- ============================================================

local M = {}


-- ── Business Endpoints ────────────────────────────────────────────────────────
-- These are the 5 documented Juice Shop attack targets.
-- All verified against a live Juice Shop instance via DevTools Network tab.
-- Requests hitting these endpoints are counted as "business actions" in the
-- feature set and are the primary signal for abuse detection.

local BUSINESS_ENDPOINTS = {

    -- 1. Forged Coupon (Cryptographic Issues / Brute Force)
    --    Attacker tries random coupon codes rapidly to discover valid ones.
    --    Normal users apply ONE coupon during checkout — not dozens.
    "^/rest/basket/%d+/coupon/.+$",

    -- 2. CAPTCHA Bypass (Broken Anti Automation)
    --    Attacker submits 10+ feedback forms in rapid succession.
    --    The trailing /? handles both /api/Feedbacks and /api/Feedbacks/
    "^/api/Feedbacks/?$",

    -- 3. Multiple Likes Race Condition (TOCTOU)
    --    Attacker hits this endpoint in a burst of concurrent requests
    --    to like the same review multiple times before the server checks.
    --    NOTE: This is /rest/products/reviews (no :id in path).
    --    Do NOT confuse with /rest/products/:id/reviews (view reviews — browse).
    "^/rest/products/reviews$",

    -- 4. Login Admin Brute Force (Broken Authentication)
    --    Attacker sends 30+ login attempts with varied credentials.
    --    Normal users log in once per session.
    "^/rest/user/login$",

    -- 5. Extra Language Brute Force (Broken Anti Automation)
    --    Attacker enumerates language codes rapidly to find hidden ones.
    --    Lives under /assets/ but is NOT a static file — special exception
    --    required in is_static_asset() below.
    "^/assets/i18n/.+%.json$",

    -- 6. Chatbot Prompt Injection (Broken Anti Automation)
    --    Attacker spams the chatbot with rapid repeated messages to extract
    --    coupon codes via prompt injection. Normal users send 1-3 messages
    --    per session with human typing pace — not dozens in rapid succession.
    "^/rest/chatbot/respond$",
}


-- ── Browse Endpoints ──────────────────────────────────────────────────────────
-- These are the endpoints a normal Juice Shop user hits while browsing.
-- Used to compute browse_to_action_ratio in features.py.
-- Attackers have near-zero browse activity — they tunnel straight to their target.
-- Normal users browse products before taking any business action.

local BROWSE_ENDPOINTS = {

    -- Product search — most common user action
    -- No $ at end because the actual request is /rest/products/search?q=apple
    -- and ngx.var.uri does not include the query string, so just matching prefix
    "^/rest/products/search",

    -- View reviews for a specific product (has :id in path)
    -- Different from /rest/products/reviews (the Multiple Likes attack target)
    "^/rest/products/%d+/reviews$",

    -- Add item to basket
    "^/api/BasketItems/?$",

    -- Update basket item quantity
    "^/api/BasketItems/%d+$",

    -- List all products
    "^/api/Products$",

    -- View a single product's details
    "^/api/Products/%d+$",

    -- View own basket
    "^/rest/basket/%d+$",

    -- Checkout flow endpoints — normal shopping activity, not attack targets.
    -- A real coupon-flow window touches all of these alongside the coupon hit.
    -- Without these in BROWSE, half the checkout window would be uncategorised
    -- and browse_to_action_ratio would undercount normal user activity.
    "^/api/Addresss$",                  -- list addresses
    "^/api/Addresss/%d+$",              -- view specific address
    "^/api/Deliverys$",                 -- list delivery options
    "^/api/Deliverys/%d+$",             -- view specific delivery option
    "^/api/Cards$",                     -- list cards
    "^/api/Cards/%d+$",                 -- view specific card
    "^/rest/wallet/balance$",           -- wallet balance check during checkout
    "^/rest/basket/%d+/checkout$",      -- proceed-to-checkout action
    "^/api/Orders$",                    -- place order (final confirmation)
    "^/rest/track%-order/.+$",          -- order tracking after purchase
}


-- ── Skip Patterns ─────────────────────────────────────────────────────────────
-- Requests matching these patterns are completely ignored by ml_analysis.lua.
-- They are never added to the Redis ZSET and never counted in any feature.
-- Without this filter, every page load would pollute the session with hundreds
-- of irrelevant static asset requests.

local SKIP_PATTERNS = {
    -- Static file extensions
    "%.png$",
    "%.jpg$",
    "%.jpeg$",
    "%.gif$",
    "%.css$",
    "%.js$",
    "%.svg$",
    "%.woff$",
    "%.woff2$",
    "%.ico$",
    "%.map$",
    "%.ttf$",
    "^/favicon",

    -- Juice Shop background polling and infrastructure
    -- These fire automatically without any user action and would pollute the
    -- feature signal. Filtering them out gives a cleaner view of user behaviour.
    "^/socket%.io/",                  -- WebSocket polling, constant background traffic
    "^/rest/admin/",                  -- application-configuration, application-version
    "^/rest/user/whoami",             -- auth status check, fires on every navigation
    "^/rest/languages$",              -- language dropdown population
    "^/rest/captcha",                 -- CAPTCHA fetch (background)
    "^/api/Quantitys",                -- Juice Shop internal product quantity data
    "^/api/Challenges",               -- CTF challenge tracker, polls constantly
    "^/api/SecurityQuestions",        -- security questions list (registration form)
    "^/rest/continue%-code/",         -- CTF continue code restoration
    "^/rest/saveLoginIp",             -- login IP tracking
    "^/$",                            -- Juice Shop homepage root, not a meaningful signal
}


-- ── Helper: is_static_asset(path) ────────────────────────────────────────────
-- Returns true if the request path is a static asset that should be ignored.
--
-- Standard check: matches any extension in SKIP_PATTERNS.
--
-- Special /assets/ logic:
--   /assets/ normally contains only static files (fonts, images, sounds).
--   BUT /assets/i18n/<lang>.json is one of our 5 attack targets.
--   So we skip the whole /assets/ tree EXCEPT the /assets/i18n/ subtree.

local function is_static_asset(path)

    -- Check extension-based skip patterns first
    for _, pattern in ipairs(SKIP_PATTERNS) do
        if string.match(path, pattern) then
            return true
        end
    end

    -- Special case: /assets/ is static EXCEPT /assets/i18n/ which is an attack target
    -- string.match returns the matched substring (truthy) or nil (falsy)
    if string.match(path, "^/assets/") and not string.match(path, "^/assets/i18n/") then
        return true
    end

    return false
end


-- ── Helper: is_business_endpoint(path) ───────────────────────────────────────
-- Returns true if the path matches one of the 5 attack target endpoints.
-- Used by ml_analysis.lua to label the request type in the ZSET entry.
-- Used by features.py (via Python regex equivalents) to compute business_action_ratio.

local function is_business_endpoint(path)
    for _, pattern in ipairs(BUSINESS_ENDPOINTS) do
        if string.match(path, pattern) then
            return true
        end
    end
    return false
end


-- ── Helper: is_browse_endpoint(path) ─────────────────────────────────────────
-- Returns true if the path matches one of the normal browsing endpoints.
-- Used by features.py to compute browse_to_action_ratio.
-- A normal user should have many browse hits for every business action.
-- An attacker skips browsing entirely and goes straight to the target endpoint.

local function is_browse_endpoint(path)
    for _, pattern in ipairs(BROWSE_ENDPOINTS) do
        if string.match(path, pattern) then
            return true
        end
    end
    return false
end


-- ── Module Export ─────────────────────────────────────────────────────────────
-- Expose the three helper functions so ml_analysis.lua can do:
--   local ep = require("endpoint_config")
--   if ep.is_static_asset(path) then return end

M.is_static_asset      = is_static_asset
M.is_business_endpoint = is_business_endpoint
M.is_browse_endpoint   = is_browse_endpoint

return M
