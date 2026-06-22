"""
features.py
-----------
Single source of truth for all ML feature computation.

This module is used by THREE places:
  1. app.py          -- live prediction (reads Redis ZSET, calls extract_features)
  2. train.py        -- training data export (same call, same features)
  3. export_session.py -- manual data collection snapshot

If feature logic ever changes, change it HERE ONLY.
Never duplicate feature math in app.py or train.py.

Input format expected by extract_features():
  A list of (timestamp_ms, endpoint_path) tuples.
  timestamp_ms  -- Unix timestamp in milliseconds (float)
  endpoint_path -- the request URI, e.g. "/rest/products/search"

  This comes from the Redis ZSET where:
    score  = timestamp_ms
    member = "{endpoint_path}|{counter}"  (counter suffix stripped before calling here)

Example:
  session_data = [
      (1715000000000.0, "/rest/products/search"),
      (1715000001500.0, "/api/Products/1"),
      (1715000003000.0, "/rest/basket/6/coupon/HACK"),
      (1715000003200.0, "/rest/basket/6/coupon/HACK"),
  ]
  result = extract_features(session_data)
"""

import re
import math
from collections import Counter


# ── Feature column order ───────────────────────────────────────────────────────
# This order must be used consistently by train.py when writing CSV columns
# and by app.py when building the feature array for sklearn.
# Never rearrange this list without retraining the model.

FEATURE_ORDER = [
    "total_requests_in_window",
    "unique_endpoints_ratio",
    "top_endpoint_dominance_ratio",
    "business_action_ratio",
    "browse_to_action_ratio",
    "avg_inter_request_ms",
    "inter_request_std_ms",
    "endpoint_entropy",
]


# ── Business endpoint patterns ─────────────────────────────────────────────────
# Python regex equivalents of the Lua patterns in endpoint_config.lua.
# These MUST match the same paths as the Lua patterns — this is the
# train-serve consistency guarantee.
#
# Key translation from Lua to Python regex:
#   Lua %d+ → Python \d+   (one or more digits)
#   Lua %.  → Python \.    (literal dot)
#   Everything else is the same (^, $, .+, /?)
#
# Verified against live Juice Shop via DevTools Network tab.

BUSINESS_PATTERNS = [
    re.compile(r'^/rest/basket/\d+/coupon/.+$'),   # Forged Coupon
    re.compile(r'^/api/Feedbacks/?$'),              # CAPTCHA Bypass
    re.compile(r'^/rest/products/reviews$'),        # Multiple Likes
    re.compile(r'^/rest/user/login$'),              # Login Brute Force
    re.compile(r'^/assets/i18n/.+\.json$'),         # Extra Language
    re.compile(r'^/rest/chatbot/respond$'),         # Chatbot Prompt Injection
]

# ── Browse endpoint patterns ───────────────────────────────────────────────────
# Normal product browsing activity.
# Normal users have many browse hits before any business action.
# Attackers skip browsing and go straight to their target.

BROWSE_PATTERNS = [
    re.compile(r'^/rest/products/search'),          # Product search (no $ — prefix match)
    re.compile(r'^/rest/products/\d+/reviews$'),    # View reviews for one product
    re.compile(r'^/api/BasketItems/?$'),            # Add item to basket
    re.compile(r'^/api/BasketItems/\d+$'),          # Update basket item
    re.compile(r'^/api/Products$'),                 # List all products
    re.compile(r'^/api/Products/\d+$'),             # View one product
    re.compile(r'^/rest/basket/\d+$'),              # View own basket

    # Checkout flow endpoints — normal shopping activity, not attack targets.
    # A real coupon-flow window touches all of these alongside the coupon hit.
    re.compile(r'^/api/Addresss$'),                 # list addresses
    re.compile(r'^/api/Addresss/\d+$'),             # view specific address
    re.compile(r'^/api/Deliverys$'),                # list delivery options
    re.compile(r'^/api/Deliverys/\d+$'),            # view specific delivery option
    re.compile(r'^/api/Cards$'),                    # list cards
    re.compile(r'^/api/Cards/\d+$'),                # view specific card
    re.compile(r'^/rest/wallet/balance$'),          # wallet balance check
    re.compile(r'^/rest/basket/\d+/checkout$'),     # proceed-to-checkout action
    re.compile(r'^/api/Orders$'),                   # place order (final confirmation)
    re.compile(r'^/rest/track-order/.+$'),          # order tracking after purchase
]


# ── Helpers: endpoint classification ──────────────────────────────────────────

def is_business_endpoint(path):
    """Return True if the path is one of the 5 attack target endpoints."""
    for pattern in BUSINESS_PATTERNS:
        if pattern.match(path):
            return True
    return False


def is_browse_endpoint(path):
    """Return True if the path is a normal product browsing endpoint."""
    for pattern in BROWSE_PATTERNS:
        if pattern.match(path):
            return True
    return False


# ── Helper: Shannon entropy ────────────────────────────────────────────────────

def calculate_entropy(endpoint_counts):
    """
    Calculate Shannon entropy of the endpoint distribution.

    Entropy measures how spread out requests are across different endpoints.
    Formula: H = -sum(p_i * log2(p_i)) for each unique endpoint i
    where p_i = count_i / total_requests

    High entropy (e.g. 2.5) = diverse browsing, many different endpoints.
    Low entropy  (e.g. 0.1) = tunnel vision, almost all requests to one endpoint.

    Args:
        endpoint_counts: Counter dict of {endpoint_path: hit_count}

    Returns:
        float -- entropy value, 0.0 if all requests went to the same endpoint
    """
    total = sum(endpoint_counts.values())
    if total == 0:
        return 0.0

    entropy = 0.0
    for count in endpoint_counts.values():
        p = count / total
        if p > 0:
            # p * log2(p) is mathematically 0 when p=0, so we skip those
            entropy -= p * math.log2(p)

    return entropy


# ── Main: extract_features ─────────────────────────────────────────────────────

def extract_features(session_data):
    """
    Compute all 8 behavioral features from a session's request history.

    Args:
        session_data: list of (timestamp_ms, endpoint_path) tuples
                      Must be sorted by timestamp ascending.
                      Comes from the Redis ZSET after stripping the counter suffix.

    Returns:
        dict with keys matching FEATURE_ORDER

    Feature descriptions and expected normal vs attack ranges:

      total_requests_in_window
        Total requests in the last 60s (all endpoints, not just BL).
        Normal:  5-30   (browsing + occasional actions)
        Attack: 20-200  (rapid repeated hitting)

      unique_endpoints_ratio  =  unique_endpoint_count / total_requests
        Fraction of requests that went to a unique endpoint (no repeats).
        Normal:  0.4-0.9  (varied browsing, many different pages)
        Attack:  0.01-0.1 (tunnel vision, hammering one endpoint)

      top_endpoint_dominance_ratio  =  most_common_endpoint_hits / total_requests
        Fraction of requests consumed by the single most popular endpoint.
        Normal:  0.1-0.4  (no single page dominates)
        Attack:  0.8-1.0  (one endpoint gets nearly everything)

      business_action_ratio  =  business_hits / total_requests
        Fraction of requests that hit the 5 attack target endpoints.
        Normal:  0.0-0.1  (most requests are browsing, not actions)
        Attack:  0.8-1.0  (almost all requests are business actions)

      browse_to_action_ratio  =  browse_hits / max(business_hits, 1)
        How many browse requests exist for each business action.
        Normal: 5-20   (lots of browsing before any action)
        Attack: 0-0.1  (no browsing, straight to target)

      avg_inter_request_ms  =  mean time between consecutive requests (ms)
        Normal:  500-3000ms  (human think time between clicks)
        Attack:  10-200ms    (automated, no think time)

      inter_request_std_ms  =  standard deviation of inter-request timing
        Humans are irregular — high std (variable timing between clicks).
        Bots are regular   — low std  (consistent automated timing).
        Normal:  200-1500ms
        Attack:  5-50ms

      endpoint_entropy  =  Shannon entropy of endpoint visit distribution
        Normal:  1.0-3.0  (diverse, spread across many endpoints)
        Attack:  0.0-0.5  (concentrated, almost all on one endpoint)
    """

    # ── Edge case: no requests ────────────────────────────────────────────────
    if not session_data:
        return {feature: 0.0 for feature in FEATURE_ORDER}

    # ── Extract timestamps and paths ──────────────────────────────────────────
    timestamps = [float(ts) for ts, _ in session_data]
    paths      = [path for _, path in session_data]
    total      = len(session_data)

    # ── Feature 1: total requests ─────────────────────────────────────────────
    total_requests_in_window = total

    # ── Feature 2: unique endpoints ratio ─────────────────────────────────────
    # set() removes duplicates — len gives count of distinct endpoint strings
    unique_count          = len(set(paths))
    unique_endpoints_ratio = round(unique_count / total, 4)

    # ── Feature 3: top endpoint dominance ratio ───────────────────────────────
    # Counter counts how many times each endpoint appeared
    # most_common(1) returns [(endpoint, count)] for the single busiest endpoint
    endpoint_counts              = Counter(paths)
    most_common_count            = endpoint_counts.most_common(1)[0][1]
    top_endpoint_dominance_ratio = round(most_common_count / total, 4)

    # ── Feature 4: business action ratio ─────────────────────────────────────
    business_hits         = sum(1 for p in paths if is_business_endpoint(p))
    business_action_ratio = round(business_hits / total, 4)

    # ── Feature 5: browse to action ratio ────────────────────────────────────
    # max(business_hits, 1) prevents division by zero when no business hits
    # A normal user with 10 browse hits and 1 business hit → ratio = 10.0
    # An attacker with 0 browse hits and 50 business hits → ratio = 0.0
    browse_hits             = sum(1 for p in paths if is_browse_endpoint(p))
    browse_to_action_ratio  = round(browse_hits / max(business_hits, 1), 4)

    # ── Features 6 & 7: inter-request timing ─────────────────────────────────
    # Need at least 2 requests to calculate an interval between them
    if len(timestamps) < 2:
        avg_inter_request_ms = 0.0
        inter_request_std_ms = 0.0
    else:
        # Calculate time gap between each pair of consecutive requests
        intervals = [
            timestamps[i + 1] - timestamps[i]
            for i in range(len(timestamps) - 1)
        ]

        avg_inter_request_ms = round(sum(intervals) / len(intervals), 2)

        # Standard deviation — measures how consistent the timing gaps are
        # Low std = very regular (bot-like), High std = irregular (human-like)
        mean     = avg_inter_request_ms
        variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        inter_request_std_ms = round(math.sqrt(variance), 2)

    # ── Feature 8: endpoint entropy ───────────────────────────────────────────
    endpoint_entropy = round(calculate_entropy(endpoint_counts), 4)

    return {
        "total_requests_in_window":    total_requests_in_window,
        "unique_endpoints_ratio":      unique_endpoints_ratio,
        "top_endpoint_dominance_ratio": top_endpoint_dominance_ratio,
        "business_action_ratio":       business_action_ratio,
        "browse_to_action_ratio":      browse_to_action_ratio,
        "avg_inter_request_ms":        avg_inter_request_ms,
        "inter_request_std_ms":        inter_request_std_ms,
        "endpoint_entropy":            endpoint_entropy,
    }


# ── Helper: dict to ordered list ──────────────────────────────────────────────

def features_to_array(feature_dict):
    """
    Convert a feature dict to an ordered list for sklearn.

    sklearn expects a fixed-order array, not a dict.
    This function extracts values in the order defined by FEATURE_ORDER.

    Usage:
        features = extract_features(session_data)
        array    = features_to_array(features)
        model.predict([array])

    Args:
        feature_dict: dict returned by extract_features()

    Returns:
        list of float values in FEATURE_ORDER sequence
    """
    return [feature_dict[name] for name in FEATURE_ORDER]
