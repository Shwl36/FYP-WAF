"""
app.py
------
WAF Admin Dashboard — Flask backend.

Serves the single-page dashboard at http://localhost:8081
Provides one JSON endpoint (/api/data) that the frontend polls every 10 seconds.
Provides one POST endpoint (/api/mode) for the WAF mode toggle.

Log file: /app/logs/error.log (mounted from host ./logs volume)
Redis:    redis:6379 (internal Docker network)
"""

import os
import re
import redis
from collections import Counter
from datetime import datetime
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# ── Configuration ──────────────────────────────────────────────────────────────
LOG_PATH   = os.path.join(os.path.dirname(__file__), "logs", "error.log")
REDIS_HOST = "redis"
REDIS_PORT = 6379

# Maximum number of log lines to scan (from end of file).
# Keeps parsing fast even when error.log grows very large.
MAX_LINES = 2000

# Number of recent alerts to show in the feed table.
ALERT_FEED_LIMIT = 50


# ── Helper: connect to Redis ───────────────────────────────────────────────────
def get_redis():
    try:
        r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)
        r.ping()
        return r
    except Exception:
        return None


# ── Helper: read last N lines from log file ────────────────────────────────────
def read_log_lines(n=MAX_LINES):
    if not os.path.isfile(LOG_PATH):
        return []
    try:
        with open(LOG_PATH, "r", errors="replace") as f:
            lines = f.readlines()
        return lines[-n:]
    except Exception:
        return []


# ── Helper: parse log lines into structured alert events ──────────────────────
#
# Four types of WAF alert lines we care about:
#
#   [WAF-CORE] summary source=SIG pattern=sql_keywords score=+2 endpoint=/rest/...
#   [WAF-CORE] ALERT (log-only, forwarding) ip=... endpoint=... total=5 mode=logging
#   [WAF-CORE] BLOCKED ip=... endpoint=... total=5 mode=blocking
#   [WAF-CORE] BUSINESS LOGIC ABUSE DETECTED by ML | ip=... | endpoint=... |
#
# We parse each into a dict with: time, type, source, endpoint, score, action

def parse_alerts(lines):
    alerts = []

    # Regex to extract the timestamp from nginx log lines
    # Format: 2026/05/12 15:42:01
    time_re    = re.compile(r'^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})')

    # Matches the final decision lines (ALERT or BLOCKED)
    decision_re = re.compile(
        r'\[WAF-CORE\] (ALERT|BLOCKED).*?ip=(\S+).*?endpoint=(\S+).*?total=(\S+)'
    )

    # Matches ML anomaly lines
    ml_re = re.compile(
        r'\[WAF-CORE\] BUSINESS LOGIC ABUSE DETECTED by ML \| ip=(\S+) \| endpoint=(\S+)'
    )

    # Matches individual pattern match summary lines (for attack type breakdown)
    summary_re = re.compile(
        r'\[WAF-CORE\] summary source=(\S+) pattern=(\S+) score=\+(\d+) endpoint=(\S+)'
    )

    for line in lines:
        time_match = time_re.match(line)
        timestamp  = time_match.group(1)[-8:] if time_match else "–"  # show HH:MM:SS only

        # ── Decision line (ALERT / BLOCKED) ───────────────────────────────────
        m = decision_re.search(line)
        if m:
            action = m.group(1)   # "ALERT" or "BLOCKED"
            alerts.append({
                "time":     timestamp,
                "type":     "SIG/EP",
                "endpoint": m.group(3),
                "score":    m.group(4),
                "action":   "Blocked" if action == "BLOCKED" else "Logged",
            })
            continue

        # ── ML anomaly line ───────────────────────────────────────────────────
        m = ml_re.search(line)
        if m:
            alerts.append({
                "time":     timestamp,
                "type":     "ML",
                "endpoint": m.group(2),
                "score":    "–",
                "action":   "Flagged",
            })
            continue

    return alerts


# ── Helper: parse attack type breakdown from summary lines ────────────────────
#
# Summary lines tell us which pattern fired (sql_keywords, script_tag, etc.)
# We map pattern names to high-level attack types for the doughnut chart.

def parse_attack_types(lines):
    summary_re = re.compile(
        r'\[WAF-CORE\] summary source=(\S+) pattern=(\S+)'
    )

    sqli_patterns = {"quote_injection", "sql_keywords", "information_schema", "comment_injection"}
    xss_patterns  = {"html_tag", "script_tag", "event_handler", "javascript_uri"}

    counts = Counter()

    for line in lines:
        m = summary_re.search(line)
        if m:
            source  = m.group(1)   # "SIG" or "EP"
            pattern = m.group(2)

            if source == "SIG":
                if pattern in sqli_patterns:
                    counts["SQLi"] += 1
                elif pattern in xss_patterns:
                    counts["XSS"] += 1
                else:
                    counts["Signature"] += 1
            elif source == "EP":
                counts["Endpoint Violation"] += 1

        elif "[WAF-CORE] BUSINESS LOGIC ABUSE DETECTED by ML" in line:
            counts["ML Anomaly"] += 1

    return dict(counts)


# ── Helper: extract top attacked endpoints ────────────────────────────────────
def parse_top_endpoints(lines, top_n=5):
    decision_re = re.compile(r'\[WAF-CORE\] (?:ALERT|BLOCKED).*?endpoint=(\S+)')
    ml_re       = re.compile(r'\[WAF-CORE\] BUSINESS LOGIC ABUSE.*?endpoint=(\S+)')

    endpoints = []
    for line in lines:
        m = decision_re.search(line) or ml_re.search(line)
        if m:
            endpoints.append(m.group(1))

    counter = Counter(endpoints)
    return [{"endpoint": ep, "count": cnt} for ep, cnt in counter.most_common(top_n)]


# ── Helper: count stat card values ────────────────────────────────────────────
def parse_stats(lines):
    total_alerts  = 0
    blocked       = 0
    ml_flags      = 0

    for line in lines:
        if "[WAF-CORE] ALERT"   in line:
            total_alerts += 1
        if "[WAF-CORE] BLOCKED" in line:
            total_alerts += 1
            blocked      += 1
        if "[WAF-CORE] BUSINESS LOGIC ABUSE DETECTED by ML" in line:
            ml_flags += 1

    return {
        "total_alerts": total_alerts,
        "blocked":      blocked,
        "ml_flags":     ml_flags,
    }


# ── Route: main dashboard page ─────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


# ── Route: all dashboard data (polled every 10s by frontend) ──────────────────
@app.route("/api/data")
def api_data():
    lines = read_log_lines()

    # WAF mode from Redis
    r       = get_redis()
    waf_mode = "logging"
    if r:
        val = r.get("waf:mode")
        if val:
            waf_mode = val

    stats        = parse_stats(lines)
    attack_types = parse_attack_types(lines)
    top_endpoints = parse_top_endpoints(lines)
    alerts       = parse_alerts(lines)

    return jsonify({
        "waf_mode":     waf_mode,
        "stats":        stats,
        "attack_types": attack_types,
        "top_endpoints": top_endpoints,
        "alerts":       list(reversed(alerts))[:ALERT_FEED_LIMIT],
        "updated_at":   datetime.now().strftime("%H:%M:%S"),
    })


# ── Route: toggle WAF mode ─────────────────────────────────────────────────────
@app.route("/api/mode", methods=["POST"])
def api_mode():
    data     = request.get_json()
    new_mode = data.get("mode", "logging")

    if new_mode not in ("logging", "blocking"):
        return jsonify({"error": "Invalid mode"}), 400

    r = get_redis()
    if not r:
        return jsonify({"error": "Redis unreachable"}), 503

    r.set("waf:mode", new_mode)
    return jsonify({"mode": new_mode, "ok": True})


# ── Main ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8081, debug=False)
