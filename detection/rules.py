import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

LOG_PATH = Path.home() / "dev" / "HabitTracker" / "logs" / "access.jsonl"
WINDOW = timedelta(seconds=60)
HABIT_PATH = re.compile(r"^/habits/(\d+)")


def load_events(path):
    events = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            event["ts"] = datetime.fromisoformat(event["ts"])
            events.append(event)
    return events


# Rule 1: many failed logins for ONE email
def detect_brute_force(events, threshold=5):
    alerts = []
    windows = defaultdict(deque)
    last_count = defaultdict(int)

    for e in events:
        if e["event"] != "login_failed":
            continue

        window = windows[e["email"]]
        window.append(e["ts"])
        while window[0] < e["ts"] - WINDOW:
            window.popleft()

        count = len(window)
        if last_count[e["email"]] < threshold <= count:
            alerts.append({
                "rule": "brute_force",
                "severity": "medium",
                "mitre": "T1110.001",
                "email": e["email"],
                "ip": e["ip"],
                "failures_in_window": count,
                "ts": e["ts"].isoformat(),
            })
        last_count[e["email"]] = count

    return alerts


# Rule 2: failed logins across MANY emails from ONE IP
def detect_credential_stuffing(events, threshold=5):
    alerts = []
    windows = defaultdict(deque)
    last_count = defaultdict(int)

    for e in events:
        if e["event"] != "login_failed":
            continue

        window = windows[e["ip"]]
        window.append((e["ts"], e["email"]))
        while window[0][0] < e["ts"] - WINDOW:
            window.popleft()

        count = len({email for _, email in window})
        if last_count[e["ip"]] < threshold <= count:
            alerts.append({
                "rule": "credential_stuffing",
                "severity": "medium",
                "mitre": "T1110.004",
                "ip": e["ip"],
                "distinct_emails_in_window": count,
                "ts": e["ts"].isoformat(),
            })
        last_count[e["ip"]] = count

    return alerts


# Rule 3: a SUCCESSFUL login right after many failures
def detect_account_takeover(events, min_failures=5):
    alerts = []
    windows = defaultdict(deque)

    for e in events:
        if e["event"] not in ("login_failed", "login_success"):
            continue

        window = windows[e["email"]]
        while window and window[0] < e["ts"] - WINDOW:
            window.popleft()

        if e["event"] == "login_failed":
            window.append(e["ts"])
        elif len(window) >= min_failures:
            alerts.append({
                "rule": "account_takeover",
                "severity": "high",
                "mitre": "T1078",
                "email": e["email"],
                "ip": e["ip"],
                "failures_before_success": len(window),
                "ts": e["ts"].isoformat(),
            })
            window.clear()

    return alerts


# Rule 4: ONE logged-in user getting 404s on MANY different habit IDs
def detect_bola_probing(events, threshold=5):
    alerts = []
    windows = defaultdict(deque)
    last_count = defaultdict(int)

    for e in events:
        if e["event"] != "http_request" or e["status"] != 404 or e["user_id"] is None:
            continue
        match = HABIT_PATH.match(e["path"])
        if not match:
            continue

        user = e["user_id"]
        window = windows[user]
        window.append((e["ts"], int(match.group(1))))
        while window[0][0] < e["ts"] - WINDOW:
            window.popleft()

        count = len({habit_id for _, habit_id in window})
        if last_count[user] < threshold <= count:
            alerts.append({
                "rule": "bola_probing",
                "severity": "medium",
                "owasp": "API1:2023",
                "user_id": user,
                "ip": e["ip"],
                "distinct_ids_in_window": count,
                "ts": e["ts"].isoformat(),
            })
        last_count[user] = count

    return alerts

FORGERY_REASONS = {"bad_signature", "bad_algorithm"}


# Rule 5: repeated forged-token attempts from ONE IP
def detect_token_forgery(events, threshold=3):
    alerts = []
    windows = defaultdict(deque)
    last_count = defaultdict(int)

    for e in events:
        if e["event"] != "auth_rejected" or e["reason"] not in FORGERY_REASONS:
            continue

        window = windows[e["ip"]]
        window.append((e["ts"], e["reason"]))
        while window[0][0] < e["ts"] - WINDOW:
            window.popleft()

        count = len(window)
        if last_count[e["ip"]] < threshold <= count:
            alerts.append({
                "rule": "token_forgery",
                "severity": "high",
                "mitre": "T1606",
                "ip": e["ip"],
                "forgery_attempts_in_window": count,
                "reasons": sorted({reason for _, reason in window}),
                "ts": e["ts"].isoformat(),
            })
        last_count[e["ip"]] = count

    return alerts

def main():
    events = load_events(LOG_PATH)
    alerts = (
        detect_brute_force(events)
        + detect_credential_stuffing(events)
        + detect_account_takeover(events)
        + detect_bola_probing(events)
        + detect_token_forgery(events)
    )
    alerts.sort(key=lambda a: a["ts"])

    print(f"Scanned {len(events)} events, {len(alerts)} alert(s)\n")
    for alert in alerts:
        print(json.dumps(alert))

if __name__ == "__main__":
    main()