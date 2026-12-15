from urllib.parse import urlparse

BASE_URL = "http://127.0.0.1:8000"


def check_local():
    host = urlparse(BASE_URL).hostname
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit(f"Refusing to run against {host}: local server only.")
    
