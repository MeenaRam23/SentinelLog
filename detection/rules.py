import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

LOG_PATH = Path.home() / "dev" / "HabitTracker" / "logs" / "access.jsonl"
WINDOW = timedelta(seconds=60)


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
                "mitre": "T1110.001",
                "email": e["email"],
                "ip": e["ip"],
                "failures_in_window": count,
                "ts": e["ts"].isoformat(),
            })
        last_count[e["email"]] = count

    return alerts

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

        distinct_emails = {email for _, email in window}
        count = len(distinct_emails)
        if last_count[e["ip"]] < threshold <= count:
            alerts.append({
                "rule": "credential_stuffing",
                "mitre": "T1110.004",
                "ip": e["ip"],
                "distinct_emails_in_window": count,
                "ts": e["ts"].isoformat(),
            })
        last_count[e["ip"]] = count

    return alerts

def main():
    events = load_events(LOG_PATH)
    alerts = detect_brute_force(events) + detect_credential_stuffing(events)

    print(f"Scanned {len(events)} events, {len(alerts)} alert(s)\n")
    for alert in alerts:
        print(json.dumps(alert))


if __name__ == "__main__":
    main()

    