# SentinelLog

**Attack simulation and log-based intrusion detection for a REST API.**

SentinelLog attacks my own [Habit Tracker API](https://github.com/MeenaRam23/HabitTracker/tree/security-logging), detects those attacks from the API's security logs, and measures how well fixes hold up. I play both sides: the attack scripts act as the red team, the detection rules act as the blue team, and every fix is checked by rerunning the attack that exposed the problem.

Along the way, the attack scripts found a real vulnerability in my login endpoint (a timing side-channel that revealed which emails were registered). I fixed it and measured the result.

---

## Results

| Attack | Before fixes | After fixes | Detected by |
|---|---|---|---|
| Username enumeration (timing) | **Vulnerable:** 5/5 real accounts identified, ~85× latency gap | **Fixed:** 0/5 identified, response times indistinguishable | Credential stuffing rule |
| Password brute force | **Vulnerable:** account cracked on attempt 13 (3.2 s) | **Fixed:** blocked with `429` on attempt 6 | Brute force + account takeover rules |
| BOLA / IDOR probing | Secure: 0 of 30 probed habit IDs exposed | Secure | BOLA probing rule |
| JWT forgery (5 variants) | Secure: 0 of 5 forged tokens accepted | Secure | Token forgery rule |

The account-takeover alert fired **1.9 seconds before** the brute-force attack succeeded. That gap between detecting an attack and responding to it is what the rate-limiting fix closes.

---

## How it works

```
 ┌──────────────────┐   HTTP requests   ┌───────────────────────────┐
 │  attacks/*.py    │ ────────────────▶ │  Habit Tracker API        │
 │  (localhost only)│                   │  FastAPI + JWT + bcrypt   │
 └──────────────────┘                   │                           │
                                        │  security_log.py writes   │
                                        │  one JSON line per event  │
                                        └─────────────┬─────────────┘
                                                      │
                                           logs/access.jsonl
                                                      │
                                        ┌─────────────▼─────────────┐
                                        │  detection/rules.py       │
                                        │  5 sliding-window rules   │
                                        │  → JSON alerts            │
                                        └───────────────────────────┘
```

The app and the detector are separate projects on purpose, mirroring how production systems work: the application emits telemetry, and a separate system consumes it.

### Security telemetry (in Habit Tracker)

Every request is logged as one JSON line ([JSON Lines](https://jsonlines.org/)), with UTC timestamps. Passwords, tokens and request bodies are never logged.

| Event | Key fields | Used to detect |
|---|---|---|
| `http_request` | `ip`, `method`, `path`, `status`, `latency_ms`, `user_id` | BOLA probing, timing analysis |
| `login_failed` | `email`, `user_exists`, `ip` | Brute force, credential stuffing |
| `login_success` | `user_id`, `email`, `ip` | Account takeover |
| `login_rate_limited` | `email`, `ip` | Confirms the defense fired |
| `auth_rejected` | `reason`, `ip`, `path` | Token forgery |

`auth_rejected` records **why** a token failed (`token_expired`, `bad_signature`, `bad_algorithm`, `malformed_token`, `bad_subject`, `unknown_user`), while the client always receives the same generic `401`. Attackers learn nothing from the response, and defenders can tell an expired session from a forged token.

---

## Detection rules

Each rule keeps a 60-second sliding window per key (email, IP or user) and is **edge-triggered**: it fires once when the threshold is crossed, not again for every event after that, to avoid alert fatigue.

| Rule | Fires when | Keyed on | Severity | Mapping |
|---|---|---|---|---|
| Brute force | ≥ 5 failed logins for one email in 60 s | email | medium | MITRE ATT&CK T1110.001 |
| Credential stuffing | ≥ 5 *distinct* emails fail from one IP in 60 s | IP | medium | MITRE ATT&CK T1110.004 |
| Account takeover | A successful login after ≥ 5 failures in 60 s | email | **high** | MITRE ATT&CK T1078 |
| BOLA probing | One logged-in user gets `404` on ≥ 5 distinct habit IDs in 60 s | user ID | medium | OWASP API1:2023 |
| Token forgery | ≥ 3 `bad_signature` / `bad_algorithm` rejections from one IP in 60 s | IP | **high** | MITRE ATT&CK T1606 |

Some of the design choices:
- **Thresholds leave room for normal users.** A person who forgets their password tries 2–3 times, and several accounts can share one household or campus IP.
- **Token forgery ignores `token_expired`**, which is normal user behavior. It requires repeated failures from one IP because rotating the signing key causes a burst of `bad_signature` that is spread across many IPs, one per user.
- **BOLA probing counts *distinct* IDs**, so refreshing one deleted habit doesn't look like probing.

---

## Attack scripts

All scripts refuse to run against anything except `127.0.0.1` / `localhost`.

| Script | What it does |
|---|---|
| `attacks/timing_enum.py` | Times failed logins for 5 real and 15 fake emails (3 trials each, median) and classifies them with a latency threshold. Measures accuracy against known ground truth. |
| `attacks/brute_force.py` | Tries a common-password wordlist against one account and stops on success or on any non-`401` response (so it reports rate limiting honestly instead of "no match"). |
| `attacks/bola_probe.py` | Seeds another user's habits, then walks habit IDs 1–30 as an attacker. Includes the attacker's own habit as a control. |
| `attacks/jwt_tamper.py` | Builds forged JWTs by hand (edited payload, `alg: none`, weak-secret guess, truncated, garbage) and checks that each is rejected. Sends a real token first as a control. |

---

## Vulnerabilities found and fixed

### 1. Login timing side-channel (username enumeration)

**Cause:** `if not user or not verify_password(...)` short-circuits, so bcrypt never ran for emails that don't exist. Failed logins took ~3 ms for unknown emails and ~240 ms for real ones, even though both returned the same `401` message.

**Fix:** always run bcrypt, comparing against a precomputed dummy hash when the user doesn't exist.

**Result:** attacker accuracy went from 5/5 real accounts identified to 0/5. The timing data is now noise, and the attacker does worse than guessing "every email is fake".

### 2. Unlimited login attempts (brute force)

**Fix:** sliding-window rate limiting of 5 failures per email and 20 per IP per 15 minutes, returning `429` with a `Retry-After` header. The limit is checked *before* the database lookup and bcrypt, so:
- blocked attackers can't make the server do expensive hashing work
- even a correct password is refused while locked, so the attacker can't confirm a guess
- fake emails are counted too, so lockout behavior doesn't reveal which accounts exist

**Result:** the brute-force attack was blocked on attempt 6. At 5 guesses per 15 minutes, a 14-million-password wordlist would take decades per account.

---

## Running it locally

**Requirements:** Python 3.10+, both repositories cloned side by side in `~/dev/`.

```bash
# 1. Start the target API (security-logging branch)
cd ~/dev/HabitTracker
git checkout security-logging
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
echo "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')" > .env
uvicorn main:app --reload
```

```bash
# 2. In a second terminal: run attacks, then detection
cd ~/dev/SentinelLog
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python3 attacks/timing_enum.py
python3 attacks/brute_force.py
python3 attacks/bola_probe.py
python3 attacks/jwt_tamper.py

python3 detection/rules.py
```

`detection/rules.py` reads `~/dev/HabitTracker/logs/access.jsonl`. Change `LOG_PATH` if your folders are elsewhere. Rate-limit counters live in memory, so restart the API between experiments to reset them.

---

## Known limitations

- **Signup still allows enumeration.** `POST /auth/signup` returns `409 Email already registered`. Fixing this properly needs an email-verification flow ("check your inbox"), which this project doesn't have.
- **Rate limits are in-memory.** They reset on restart, aren't shared across multiple server processes, and the tracking dictionaries grow with every new email or IP. Production systems use a shared store with expiry, such as Redis.
- **Lockout can be abused.** An attacker can lock a real user out for 15 minutes by failing logins on their email. Larger systems add CAPTCHAs or email unlock links.
- **Client IPs behind a proxy.** Deployed behind a reverse proxy (e.g. Render), `request.client.host` is the proxy's IP. Per-IP limits and rules need the `X-Forwarded-For` header, read only from the trusted proxy, since clients can spoof it.
- **Patient attackers can stay under the thresholds.** One attempt per minute never trips a 60-second rule. Behavioral anomaly detection (see roadmap) is meant to cover this gap.
- **Detection runs in batch,** re-reading the whole log, not in real time.
- **Thresholds are hand-picked**, not tuned on real traffic.

---

## Roadmap

- [ ] Normal-traffic generator, so detection is tested against realistic background activity and false-positive rates can be measured
- [ ] ML anomaly detection: per-user/IP behavioral features with an Isolation Forest, compared against the rules
- [ ] Injection and path-traversal payload attacks
- [ ] Alert dashboard

---

## Ethics

Every attack in this repository targets a server I own, running on my own machine. The scripts include a hard check that refuses any target other than localhost. Don't point these techniques at systems you don't have explicit permission to test.
