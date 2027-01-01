"""Bardcastle Firewall dashboard API (phase 1, read-only, authenticated).

A small FastAPI service that exposes read-only firewall state as JSON for the
web dashboard. Read-only: there are no mutating endpoints. Every endpoint
requires a logged-in session except the two in PUBLIC_API_ROUTES, which the
login screen itself has to reach. See webui/README.md for the design.
"""

import asyncio
import logging
import os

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


def _source(request: Request) -> str:
    """Client address for throttling. No proxy sits in front of this service,
    so request.client is the real peer and no forwarded header is trusted."""
    return request.client.host if request.client else "unknown"


# --- auth endpoints (unauthenticated: see PUBLIC_API_ROUTES) ---

@app.get("/api/authstate")
def authstate(request: Request) -> dict:
    return {
        "authenticated": bool(request.session.get("auth")),
        "password_set": auth.password_is_set(),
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
        return {"ok": True}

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


@app.post("/api/logout", dependencies=_auth)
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
