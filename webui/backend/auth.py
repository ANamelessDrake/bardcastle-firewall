"""Authentication for the dashboard.

Password-based login backed by a PBKDF2 hash and a signed session cookie.
Secrets live in /etc/bardcastle-web (owned by the bardcastle-web service user),
never in the repo. Run `python auth.py set-password` (reads the password from
stdin) to set or change the password.

Also holds the failed-login throttle, so every decision about whether a login
attempt is allowed lives in one module.
"""

import hashlib
import hmac
import json
import secrets
import sys
import time
from pathlib import Path

WEB_DIR = Path("/etc/bardcastle-web")
AUTH_FILE = WEB_DIR / "auth.json"
SECRET_FILE = WEB_DIR / "secret.key"

_ITERATIONS = 200_000


def load_session_secret() -> str:
    """Signing key for the session cookie; ephemeral fallback for dev."""
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text().strip()
    return secrets.token_hex(32)


def password_is_set() -> bool:
    return AUTH_FILE.exists()


def set_password(password: str) -> None:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), _ITERATIONS
    ).hex()
    WEB_DIR.mkdir(parents=True, exist_ok=True)
    AUTH_FILE.write_text(json.dumps({"salt": salt, "hash": digest}))
    AUTH_FILE.chmod(0o600)


def verify_password(password: str) -> bool:
    if not AUTH_FILE.exists():
        return False
    try:
        data = json.loads(AUTH_FILE.read_text())
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(data["salt"]), _ITERATIONS
        ).hex()
    except (ValueError, KeyError, OSError):
        return False
    return hmac.compare_digest(digest, data["hash"])


def new_csrf_token() -> str:
    """A per-session token for state-changing requests.

    SameSite=lax already stops a cross-site form POST carrying the session
    cookie, but it is one browser behaviour standing between a logged-in
    operator and a request that changes the firewall's DNS policy. A token the
    attacker's page cannot read is a second, independent barrier.
    """
    return secrets.token_urlsafe(32)


def csrf_ok(session: dict, provided: str | None) -> bool:
    expected = session.get("csrf")
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


class LoginThrottle:
    """Per-source failed-login limiter.

    Counters are kept in memory on purpose. One uvicorn process serves the
    dashboard, it is reachable only from the LAN and from admin VPN clients,
    and a restart clearing the counters is a smaller problem than another
    state file to own in /etc/bardcastle-web. A restart is also not a way in:
    the attacker cannot cause one.

    Two mechanisms, because they stop different things. The delay makes each
    individual guess cost real time, which is what slows a slow trickle that
    never reaches the limit. The lockout stops a burst outright.

    The clock is injectable so tests do not have to sleep.
    """

    def __init__(self, limit: int = 5, window: float = 300.0,
                 lockout: float = 900.0, delay: float = 1.0,
                 clock=time.monotonic) -> None:
        self.limit = limit
        self.window = window
        self.lockout = lockout
        self.delay = delay
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def locked_for(self, source: str) -> float:
        """Seconds left on this source's lockout, 0.0 if it may try now."""
        until = self._locked_until.get(source)
        if until is None:
            return 0.0
        remaining = until - self._clock()
        if remaining <= 0:
            self._locked_until.pop(source, None)
            self._failures.pop(source, None)
            return 0.0
        return remaining

    def record_failure(self, source: str) -> float:
        """Count a failed attempt. Returns the lockout imposed, or 0.0."""
        now = self._clock()
        recent = [t for t in self._failures.get(source, []) if now - t < self.window]
        recent.append(now)
        self._failures[source] = recent
        if len(recent) >= self.limit:
            self._locked_until[source] = now + self.lockout
            return self.lockout
        return 0.0

    def record_success(self, source: str) -> None:
        self._failures.pop(source, None)
        self._locked_until.pop(source, None)

    def prune(self) -> None:
        """Drop sources with nothing left to remember.

        Without this the dictionaries grow once per source address seen, which
        over a long uptime is a slow leak driven by whoever is scanning.
        """
        now = self._clock()
        for source in list(self._failures):
            if all(now - t >= self.window for t in self._failures[source]):
                if self._locked_until.get(source, 0) <= now:
                    self._failures.pop(source, None)
                    self._locked_until.pop(source, None)

    def failure_count(self, source: str) -> int:
        now = self._clock()
        return sum(1 for t in self._failures.get(source, []) if now - t < self.window)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "set-password":
        pw = sys.stdin.readline().rstrip("\n")
        if not pw:
            print("empty password; aborting", file=sys.stderr)
            sys.exit(1)
        set_password(pw)
        print(f"password set in {AUTH_FILE}")
    else:
        print("usage: python auth.py set-password  (password on stdin)",
              file=sys.stderr)
        sys.exit(2)
