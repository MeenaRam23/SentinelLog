import random
import statistics
import time
from urllib.parse import urlparse

import requests

BASE_URL = "http://127.0.0.1:8000"

host = urlparse(BASE_URL).hostname
if host not in ("127.0.0.1", "localhost"):
    raise SystemExit(f"Refusing to run against {host}: local server only.")

REAL_ACCOUNTS = [f"victim{i}@test.com" for i in range(1, 6)]
FAKE_ACCOUNTS = [f"ghost{i}@test.com" for i in range(1, 16)]
PASSWORD = "CorrectHorse123"
TRIALS = 3


def seed_accounts():
    for email in REAL_ACCOUNTS:
        r = requests.post(
            f"{BASE_URL}/auth/signup",
            json={"email": email, "password": PASSWORD},
        )
        if r.status_code not in (201, 409):
            raise SystemExit(f"Signup failed for {email}: {r.status_code} {r.text}")
        
def time_login(email):
    times = []
    for _ in range(TRIALS):
        start = time.perf_counter()
        requests.post(
            f"{BASE_URL}/auth/login",
            json={"email": email, "password": "wrong-password"},
        )
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)

def main():
    seed_accounts()

    candidates = REAL_ACCOUNTS + FAKE_ACCOUNTS
    random.shuffle(candidates)

    results = {email: time_login(email) for email in candidates}

    times = list(results.values())
    threshold = (min(times) + max(times)) / 2
    guessed_real = {email for email, t in results.items() if t > threshold}

    print(f"{'email':<22}{'median ms':>10}  guess   actual")
    for email, t in sorted(results.items(), key=lambda kv: kv[1], reverse=True):
        guess = "REAL" if email in guessed_real else "fake"
        actual = "REAL" if email in REAL_ACCOUNTS else "fake"
        print(f"{email:<22}{t:>10.1f}  {guess:<6}  {actual}")

    real = set(REAL_ACCOUNTS)
    found = len(guessed_real & real)
    false_alarms = len(guessed_real - real)
    print(f"\nThreshold: {threshold:.1f} ms")
    print(f"Found {found}/{len(real)} real accounts, {false_alarms} false positives")


if __name__ == "__main__":
    main()