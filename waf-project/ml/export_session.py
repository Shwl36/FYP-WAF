"""
export_session.py
-----------------
Run this script during data collection to snapshot the current 60-second
sliding window and save it as one training row.

The script reads the session ZSET from Redis, computes all 8 features
using features.py (the same code that runs during live prediction),
shows you the values, and saves to CSV if you confirm.

Workflow:
  1. Browse Juice Shop normally for at least 60 seconds
     (search products, view reviews, add to basket, etc.)
  2. Run: python3 export_session.py
  3. Review the 8 feature values shown
  4. Press y to save the row, n to discard
  5. Keep browsing to collect more rows
  6. Run reset_session.py between different browsing patterns
     (e.g. after finishing a checkout session, before starting a browse-only session)

Target: 50-100 rows of varied normal browsing before training.

Usage:
    python3 export_session.py
"""

import os
import sys
import csv
import redis

# features.py is in the same directory as this script.
# We add this directory to the Python path so the import works
# regardless of where the script is called from.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import features as feat

# ── Configuration ──────────────────────────────────────────────────────────────
# Redis is exposed on 6380 externally. Docker maps host:6380 → container:6379.
REDIS_HOST = "localhost"
REDIS_PORT = 6380

# Training data output file
CSV_PATH = os.path.join(os.path.dirname(__file__), "data", "normal_traffic.csv")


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


# ── Step 2: Find the active session ───────────────────────────────────────────
# Scans Redis for session ZSET keys in the format: session:ip:ADDRESS:requests
# If only one exists, uses it automatically.
# If multiple exist (multiple IPs browsed), asks user to pick one.
def detect_session(r):
    request_keys = r.keys("session:ip:*:requests")

    if not request_keys:
        print("\n[INFO] No session data found in Redis.")
        print("Browse Juice Shop for at least 60 seconds then run this script again.")
        print("Make sure you are hitting tracked endpoints (search, basket, reviews).")
        exit(0)

    if len(request_keys) == 1:
        full_key    = request_keys[0]
        session_key = full_key.replace("session:", "", 1).replace(":requests", "", 1)
        entry_count = r.zcard(full_key)
        print(f"[OK] Session found : {session_key}  ({entry_count} requests in window)")
        return session_key

    # Multiple IPs found — show list and ask user to pick
    print(f"\n[INFO] Found {len(request_keys)} sessions:")
    for i, key in enumerate(request_keys):
        sid   = key.replace("session:", "", 1).replace(":requests", "", 1)
        count = r.zcard(key)
        print(f"  [{i + 1}] {sid}  ({count} requests in window)")

    while True:
        choice = input("\nWhich session to export? Enter number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(request_keys):
            full_key    = request_keys[int(choice) - 1]
            session_key = full_key.replace("session:", "", 1).replace(":requests", "", 1)
            return session_key
        print("Invalid choice. Please enter a number from the list.")


# ── Step 3: Read the session ZSET ─────────────────────────────────────────────
# Reads all entries from the sliding window ZSET.
# Each entry was written by ml_analysis.lua as:
#   score  = timestamp in milliseconds
#   member = "{path}|{counter}"
#
# We strip the counter suffix and return (timestamp_ms, path) tuples
# sorted by timestamp — the format that features.py expects.
def read_session_data(r, session_key):
    zset_key = f"session:{session_key}:requests"

    # Read ALL entries in the ZSET (0 to +inf covers all timestamps)
    # withscores=True returns [(member, score), ...] sorted by score ascending
    entries = r.zrangebyscore(zset_key, 0, "+inf", withscores=True)

    if not entries:
        print("\n[INFO] The session window is currently empty.")
        print("This happens if more than 60 seconds have passed since your last action.")
        print("Keep browsing and run this script within 60 seconds of your last click.")
        exit(0)

    # Parse member format: "/rest/products/search|42" → "/rest/products/search"
    session_data = []
    for member, score in entries:
        path = member.split("|")[0]
        session_data.append((float(score), path))

    session_data.sort(key=lambda x: x[0])
    return session_data


# ── Step 4: Show request summary ──────────────────────────────────────────────
# Shows the user what endpoints were tracked in this window so they can
# decide whether the session looks like good training data.
def display_request_summary(session_data):
    from collections import Counter

    print(f"\n[OK] {len(session_data)} requests captured in this window:")

    paths         = [path for _, path in session_data]
    path_counts   = Counter(paths)

    for path, count in path_counts.most_common():
        label = ""
        if feat.is_business_endpoint(path):
            label = "  ← BUSINESS"
        elif feat.is_browse_endpoint(path):
            label = "  ← browse"
        print(f"     {count:3}x  {path}{label}")


# ── Step 5: Display computed features ─────────────────────────────────────────
# Shows all 8 feature values so the user can judge whether this row
# represents realistic normal behaviour before saving it.
def display_features(feature_dict):
    print(f"\n{'─' * 55}")
    print(f"  8 Features (this is what the ML model will train on)")
    print(f"{'─' * 55}")
    print(f"  total_requests_in_window       : {feature_dict['total_requests_in_window']}")
    print(f"  unique_endpoints_ratio         : {feature_dict['unique_endpoints_ratio']}")
    print(f"  top_endpoint_dominance_ratio   : {feature_dict['top_endpoint_dominance_ratio']}")
    print(f"  business_action_ratio          : {feature_dict['business_action_ratio']}")
    print(f"  browse_to_action_ratio         : {feature_dict['browse_to_action_ratio']}")
    print(f"  avg_inter_request_ms           : {feature_dict['avg_inter_request_ms']}")
    print(f"  inter_request_std_ms           : {feature_dict['inter_request_std_ms']}")
    print(f"  endpoint_entropy               : {feature_dict['endpoint_entropy']}")
    print(f"{'─' * 55}")


# ── Step 6: Save row to CSV ────────────────────────────────────────────────────
# Creates the CSV with a header row if it does not exist yet.
# Appends the feature row in FEATURE_ORDER column sequence.
def save_to_csv(feature_dict):
    file_exists = os.path.isfile(CSV_PATH)

    os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)

    with open(CSV_PATH, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=feat.FEATURE_ORDER)

        if not file_exists:
            writer.writeheader()
            print(f"[OK] Created new CSV: {CSV_PATH}")

        writer.writerow({col: feature_dict[col] for col in feat.FEATURE_ORDER})


# ── Helper: count rows in CSV ──────────────────────────────────────────────────
def count_csv_rows():
    if not os.path.isfile(CSV_PATH):
        return 0
    with open(CSV_PATH, "r") as f:
        return sum(1 for line in f) - 1


# ── Main ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 55)
    print("WAF Session Feature Exporter")
    print("=" * 55)

    r            = connect_redis()
    session_key  = detect_session(r)
    session_data = read_session_data(r, session_key)

    display_request_summary(session_data)

    feature_dict = feat.extract_features(session_data)
    display_features(feature_dict)

    # Ask user whether to save this row
    while True:
        answer = input("\nSave this row? (y/n): ").strip().lower()
        if answer in ("y", "n"):
            break
        print("Please enter y or n.")

    if answer == "y":
        save_to_csv(feature_dict)
        total = count_csv_rows()
        print(f"[OK] Row saved. Total rows in CSV: {total}")

        if total < 50:
            print(f"[INFO] Need at least 50 rows before training. Keep collecting.")
        else:
            print(f"[INFO] You have {total} rows — enough to train when ready.")
            print(f"       Run: python3 train.py")
    else:
        print("[OK] Discarded.")

    print(f"\n[DONE] Keep browsing to collect more rows.")
    print(f"       Run reset_session.py to clear Redis between different session types.")
