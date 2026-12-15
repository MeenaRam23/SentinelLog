from urllib.parse import urlparse

import requests

BASE_URL = "http://127.0.0.1:8000"


def check_local():
    host = urlparse(BASE_URL).hostname
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit(f"Refusing to run against {host}: local server only.")


def get_token(email, password):
    requests.post(f"{BASE_URL}/auth/signup", json={"email": email, "password": password})
    r = requests.post(f"{BASE_URL}/auth/login", json={"email": email, "password": password})
    r.raise_for_status()
    return r.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}