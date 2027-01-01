"""Bardcastle Firewall dashboard API (phase 1, read-only, authenticated).

A small FastAPI service that exposes read-only firewall state as JSON for the
web dashboard. Read-only: there are no mutating endpoints. Every endpoint
requires a logged-in session except the two in PUBLIC_API_ROUTES, which the
login screen itself has to reach. See webui/README.md for the design.
"""

import asyncio
import logging
import os
import threading

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

import auth
import data

app = FastAPI(
    title="Bardcastle Firewall Dashboard",
    description="Read-only firewall state for the LAN dashboard (phase 1).",
    version="0.1.0",
)

# Signed session cookie; https_only so it is never sent over plain HTTP.
app.add_middleware(
    SessionMiddleware,
    secret_key=auth.load_session_secret(),
    https_only=True,
    same_site="lax",
)

_SPA_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend", "dist")

_log = logging.getLogger("uvicorn.error")

# The complete set of API routes that may be reached without a session. The
# login screen calls both before it has one: /api/authstate to find out whether
# a password has been set at all, /api/login to get a session. Anything else
# being on this list is a bug, and tests/test_webui_auth.py fails both if a
# route escapes the dependency and if this declaration is widened to cover it.
PUBLIC_API_ROUTES = frozenset({"/api/authstate", "/api/login"})

# Failed-login throttle. Per source address, in the process; see auth.py.
_throttle = auth.LoginThrottle()


def require_auth(request: Request) -> None:
    if not request.session.get("auth"):
        raise HTTPException(status_code=401, detail="login required")


def _locked_out(remaining: float) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail="too many failed attempts",
        headers={"Retry-After": str(int(remaining) + 1)},
    )


def require_csrf(request: Request) -> None:
    """Guard every state-changing request.

    Checked in addition to require_auth, never instead of it. Also rejects a
    cross-origin request outright when the browser sends an Origin header,
    which costs nothing here because the dashboard and its API are the same
    origin by construction.
    """
    origin = request.headers.get("origin")
    if origin:
        expected = f"{request.url.scheme}://{request.url.netloc}"
        if origin != expected:
            raise HTTPException(status_code=403, detail="cross-origin request")
    if not auth.csrf_ok(request.session, request.headers.get("x-csrf-token")):
        raise HTTPException(status_code=403, detail="missing or stale CSRF token")


def _source(request: Request) -> str:
    """Client address for throttling. No proxy sits in front of this service,
    so request.client is the real peer and no forwarded header is trusted."""
    return request.client.host if request.client else "unknown"


# --- auth endpoints (unauthenticated: see PUBLIC_API_ROUTES) ---

@app.get("/api/authstate")
def authstate(request: Request) -> dict:
    authenticated = bool(request.session.get("auth"))
    # Mint lazily as well as at login, so a session created before CSRF
    # protection existed still gets a token instead of silently failing every
    # mutation.
    if authenticated and not request.session.get("csrf"):
        request.session["csrf"] = auth.new_csrf_token()
    return {
        "authenticated": authenticated,
        "password_set": auth.password_is_set(),
        # Readable only by whoever holds the session cookie, and no CORS
        # headers are configured, so a cross-site page cannot read the reply.
        "csrf_token": request.session.get("csrf") if authenticated else None,
    }


@app.post("/api/login")
async def login(request: Request) -> dict:
    source = _source(request)
    # Cheap early rejection, so a locked-out source does not even get its
    # request body read. The decision that counts is the one below.
    if _throttle.locked_for(source):
        raise _locked_out(_throttle.locked_for(source))

    try:
        body = await request.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}

    # Check and count in one step, with no await in between. Checking before
    # the await was wrong: every request parked in `await request.json()` saw
    # a clean record, because none of them had recorded its failure yet, so an
    # attacker opening connections in parallel got as many guesses as the
    # backlog allowed no matter what the limit said. Counting the attempt
    # before verifying it means the (limit + 1)th concurrent request is
    # refused even though none of the first `limit` has finished.
    remaining = _throttle.locked_for(source)
    if remaining:
        raise _locked_out(remaining)
    lockout = _throttle.record_failure(source)

    if auth.verify_password(body.get("password", "")):
        _throttle.record_success(source)  # clears the attempt counted above
        request.session["auth"] = True
        request.session["csrf"] = auth.new_csrf_token()
        return {"ok": True, "csrf_token": request.session["csrf"]}

    _throttle.prune()
    if lockout:
        _log.warning("dashboard login locked out %s for %.0fs after %d failures",
                     source, lockout, _throttle.limit)
    # Charge every wrong guess the same wall-clock cost, so a trickle that
    # never reaches the lockout is still slow. await, not sleep, so one
    # attacker cannot stall the event loop for everyone else.
    await asyncio.sleep(_throttle.delay)
    raise HTTPException(status_code=401, detail="invalid password")


# --- everything below requires a session ---

_auth = [Depends(require_auth)]
# Every state-changing endpoint carries both guards. /api/login cannot: it is
# what issues the token.
_mutating = [Depends(require_auth), Depends(require_csrf)]


@app.post("/api/logout", dependencies=_mutating)
def logout(request: Request) -> dict:
    request.session.clear()
    return {"ok": True}


@app.get("/api/health", dependencies=_auth)
def health() -> dict:
    """Liveness for an operator with a session, not for an external monitor.

    systemd already knows whether the process is up; anything unauthenticated
    here is a free confirmation to a scanner that something is listening.
    """
    return {"ok": True}


@app.get("/api/status", dependencies=_auth)
def status() -> dict:
    return {
        "interfaces": data.get_interfaces(),
        "resources": data.get_resources(),
    }


@app.get("/api/leases", dependencies=_auth)
def leases() -> dict:
    return {"leases": data.get_leases()}


@app.get("/api/firewall", dependencies=_auth)
def firewall() -> dict:
    return data.get_firewall()


@app.get("/api/vpn", dependencies=_auth)
def vpn() -> dict:
    return data.get_vpn_clients()


@app.get("/api/events", dependencies=_auth)
def events(limit: int = 50) -> dict:
    return {"events": data.get_events(limit=limit)}


@app.get("/api/bandwidth", dependencies=_auth)
def bandwidth() -> dict:
    return data.get_bandwidth()


@app.get("/api/dns", dependencies=_auth)
def dns() -> dict:
    return data.get_dns_top()


@app.get("/api/dns/host", dependencies=_auth)
def dns_host(ip: str) -> dict:
    return data.get_host_dns(ip)


@app.get("/api/ids", dependencies=_auth)
def ids() -> dict:
    return data.get_ids()


@app.get("/api/dnsblock", dependencies=_auth)
def dnsblock() -> dict:
    return data.get_dns_blocking()


# --- the only state-changing endpoint ---------------------------------------
#
# Everything else in this API is a read, deliberately, and that is still the
# rule for system state: the firewall, the VPN and the network stay CLI-only.
# This one exists because an ad-blocking switch nobody can reach from the
# dashboard is a switch nobody uses. It is narrow on purpose: a fixed set of
# actions, each mapping to an exact sudoers entry, none of which accepts a
# path, a URL or a domain name.

# One action at a time. An update downloads a list and restarts dnsmasq; two
# of them interleaving would have one restart land while the other is still
# swapping files.
_dnsblock_lock = threading.Lock()


@app.post("/api/dnsblock/action", dependencies=_mutating)
def dnsblock_action(request: Request, body: dict) -> dict:
    """Run one allowlisted dnsblock action.

    Defined with def, not async def, so Starlette runs it in a worker thread:
    the underlying command can take seconds and would otherwise block the
    event loop for every other client.
    """
    action = str(body.get("action", ""))
    preset = body.get("list")
    preset = str(preset) if preset is not None else None

    if not _dnsblock_lock.acquire(blocking=False):
        raise HTTPException(status_code=409,
                            detail="another DNS blocking change is running")
    try:
        result = data.run_dnsblock(action, preset)
    finally:
        _dnsblock_lock.release()

    if not result.get("ok"):
        _log.warning("dashboard dnsblock %s from %s failed: %s",
                     action, _source(request), result.get("error"))
        raise HTTPException(status_code=400,
                            detail=result.get("error", "failed"))
    _log.info("dashboard dnsblock %s from %s", action, _source(request))
    return {"ok": True, "output": result.get("output", ""),
            "status": data.get_dns_blocking()}


@app.get("/api/events/stream", dependencies=_auth)
async def events_stream() -> StreamingResponse:
    """Server-Sent Events: push new event-log lines as they are written."""
    async def gen():
        try:
            f = open(data.EVENTS_FILE)
        except OSError:
            yield ": no event log\n\n"
            return
        f.seek(0, 2)  # start at end; only stream new lines
        try:
            while True:
                line = f.readline()
                if line.strip():
                    yield f"data: {line.strip()}\n\n"
                else:
                    yield ": ping\n\n"  # heartbeat keeps the connection open
                    await asyncio.sleep(3)
        finally:
            f.close()

    return StreamingResponse(gen(), media_type="text/event-stream")


# Serve the built SPA at the site root. Mounted last so the /api routes above
# take precedence. html=True serves index.html for client-side routes.
if os.path.isdir(_SPA_DIR):
    app.mount("/", StaticFiles(directory=_SPA_DIR, html=True), name="spa")
