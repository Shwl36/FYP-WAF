"""
reset_session.py
----------------
Run this script between different browsing scenarios during data collection.

Deletes all Redis keys for your session so the next browsing session
starts with a completely empty sliding window.

When to run this:
  - After saving a checkout session → before starting a browse-only session
  - After saving a coupon session → before starting a review session
  - Any time you want a clean slate before a different behaviour pattern

What gets deleted:
  session:ip:ADDRESS:requests   (the ZSET of request entries)
  session:ip:ADDRESS:counter    (the unique member counter)
  session:ip:ADDRESS:ml_flag    (the anomaly score if one was set)

What is NOT deleted:
  waf:mode  (WAF operating mode — must stay)

Usage:
    python3 reset_session.py
"""

import redis

# ── Configuration ──────────────────────────────────────────────────────────────
REDIS_HOST = "localhost"
REDIS_PORT = 6380

# All key suffixes that ml_analysis.lua creates per session
SESSION_KEY_SUFFIXES = [
    ":requests",
    ":counter",
    ":ml_flag",
]


# ── Step 1: Connect to Redis ───────────────────────────────────────────────────
def connect_redis():
    try:
        r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        r.ping()
        print(f"[OK] Connected to Redis at {REDIS_HOST}:{REDIS_PORT}")
        return r
    except Exception as e:
        print(f"[ERROR] Cannot connect to Redis: {e}")
        print("Make sure Docker containers are running: docker compose up -d")
        exit(1)


# ── Step 2: Find active sessions ───────────────────────────────────────────────
# Scans for session keys (any suffix) to find which IPs have session data.
# Returns a list of unique session IDs like ["ip:172.18.0.1"].
def find_sessions(r):
    all_session_keys = r.keys("session:ip:*")

    if not all_session_keys:
        print("[INFO] No session keys found in Redis — already clean.")
        exit(0)

    # Extract unique session IDs from key names
    # Key format: "session:{session_id}:{suffix}"
    # Split on first and last colon clusters to get the session_id part
    session_ids = set()
    for key in all_session_keys:
        # "session:ip:172.18.0.1:requests" → strip "session:" prefix
        # then strip the last ":suffix" part
        without_prefix = key[len("session:"):]  # "ip:172.18.0.1:requests"
        for suffix in SESSION_KEY_SUFFIXES:
            if without_prefix.endswith(suffix):
                session_id = without_prefix[: -len(suffix)]  # "ip:172.18.0.1"
                session_ids.add(session_id)
                break

    return sorted(session_ids)


# ── Step 3: Delete all keys for a session ─────────────────────────────────────
# Builds the full key name for each suffix and deletes them all in one DEL call.
def reset_session(r, session_id):
    keys_to_delete = [
        f"session:{session_id}{suffix}"
        for suffix in SESSION_KEY_SUFFIXES
    ]

    # Filter to only keys that actually exist right now
    existing = [k for k in keys_to_delete if r.exists(k)]

    if not existing:
        print(f"[INFO] No keys found for {session_id} — already clean.")
        return

    deleted = r.delete(*existing)
    print(f"[OK] Deleted {deleted} key(s) for {session_id}.")
    print(f"[OK] Redis is clean — ready for next session.")


# ── Main ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 50)
    print("WAF Session Reset")
    print("=" * 50)

    r           = connect_redis()
    session_ids = find_sessions(r)

    if len(session_ids) == 1:
        reset_session(r, session_ids[0])
    else:
        print(f"\n[INFO] Found {len(session_ids)} session(s):")
        for i, sid in enumerate(session_ids):
            print(f"  [{i + 1}] {sid}")

        while True:
            choice = input("\nWhich session to reset? Enter number: ").strip()
            if choice.isdigit() and 1 <= int(choice) <= len(session_ids):
                reset_session(r, session_ids[int(choice) - 1])
                break
            print("Invalid choice.")

    print("\n[DONE] Start a new Juice Shop session when ready.")
