"""Authentication coverage and login-throttle tests for the dashboard API.

Run from the repo root on a workstation (not on the appliance):

    python3 -m unittest discover -s tests -v

stdlib unittest on purpose. The appliance has no test tooling and does not need
any: these tests import the FastAPI app and never touch system state. The
behavioural half needs httpx for starlette's TestClient and skips without it
(pip install -r webui/backend/requirements-dev.txt).
"""

import asyncio
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND = REPO_ROOT / "webui" / "backend"
# The backend imports its siblings as top-level modules (import auth, import
# data) because it runs with webui/backend as the working directory.
sys.path.insert(0, str(BACKEND))

import app as webui  # noqa: E402
import auth  # noqa: E402
from starlette.requests import Request as StarletteRequest  # noqa: E402

try:
    import httpx
    from starlette.testclient import TestClient
    HAVE_TESTCLIENT = True
    HAVE_HTTPX = True
except ImportError:  # httpx missing
    HAVE_TESTCLIENT = False
    HAVE_HTTPX = False

# Written out in full, deliberately. app.PUBLIC_API_ROUTES is what the code
# believes; this is what was agreed. Widening one without the other fails.
EXPECTED_PUBLIC = {"/api/authstate", "/api/login"}


def api_routes():
    """Every route under /api, with its path and method set."""
    for route in webui.app.routes:
        path = getattr(route, "path", "")
        if path == "/api" or path.startswith("/api/"):
            yield route


def guard_calls(dependant, seen=None) -> set:
    """Every dependency callable reachable from a route, at any depth.

    Walks the tree rather than reading the top level: a require_auth nested
    inside some other dependency still protects the route, and a route that
    looks protected because its dependency list is non-empty may not be.
    """
    if seen is None:
        seen = set()
    for dep in dependant.dependencies:
        if dep.call is not None:
            seen.add(dep.call)
        guard_calls(dep, seen)
    return seen


class PublicRouteSet(unittest.TestCase):
    """The set of endpoints reachable without a session is pinned to two."""

    def test_declared_set_is_the_agreed_set(self):
        self.assertEqual(set(webui.PUBLIC_API_ROUTES), EXPECTED_PUBLIC)

    def test_every_other_api_route_requires_auth(self):
        unguarded = sorted(
            route.path for route in api_routes()
            if webui.require_auth not in guard_calls(route.dependant)
        )
        self.assertEqual(
            unguarded, sorted(EXPECTED_PUBLIC),
            "an /api route is reachable without a session; either add "
            "dependencies=_auth to it or, if that is truly intended, change "
            "EXPECTED_PUBLIC here and in app.PUBLIC_API_ROUTES together",
        )

    def test_there_are_routes_to_check(self):
        # A test that selects nothing passes. Guard against an import or
        # mounting change that leaves api_routes() empty.
        self.assertGreater(len(list(api_routes())), 10)


@unittest.skipUnless(HAVE_TESTCLIENT, "httpx not installed")
class UnauthenticatedRequests(unittest.TestCase):
    """The declaration above is checked against real requests, not only
    against the route table: a dependency can be present and still not deny."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(webui.app)

    def test_protected_routes_answer_401(self):
        for route in api_routes():
            if route.path in EXPECTED_PUBLIC:
                continue
            for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
                with self.subTest(path=route.path, method=method):
                    res = self.client.request(method, route.path)
                    self.assertEqual(
                        res.status_code, 401,
                        f"{method} {route.path} answered {res.status_code}",
                    )

    def test_authstate_is_reachable(self):
        res = self.client.get("/api/authstate")
        self.assertEqual(res.status_code, 200)
        self.assertFalse(res.json()["authenticated"])


class Throttle(unittest.TestCase):
    """Counting and lockout, on a fake clock so nothing sleeps."""

    def setUp(self):
        self.now = 1000.0
        self.t = auth.LoginThrottle(limit=3, window=60, lockout=300,
                                    delay=0, clock=lambda: self.now)

    def test_under_the_limit_is_not_locked(self):
        for _ in range(2):
            self.assertEqual(self.t.record_failure("10.0.1.50"), 0.0)
        self.assertEqual(self.t.locked_for("10.0.1.50"), 0.0)

    def test_limit_locks_out(self):
        for _ in range(2):
            self.t.record_failure("10.0.1.50")
        self.assertEqual(self.t.record_failure("10.0.1.50"), 300)
        self.assertAlmostEqual(self.t.locked_for("10.0.1.50"), 300)

    def test_lockout_expires(self):
        for _ in range(3):
            self.t.record_failure("10.0.1.50")
        self.now += 299
        self.assertGreater(self.t.locked_for("10.0.1.50"), 0)
        self.now += 2
        self.assertEqual(self.t.locked_for("10.0.1.50"), 0.0)

    def test_failures_age_out_of_the_window(self):
        self.t.record_failure("10.0.1.50")
        self.t.record_failure("10.0.1.50")
        self.now += 61  # first two are now older than the window
        self.assertEqual(self.t.failure_count("10.0.1.50"), 0)
        self.assertEqual(self.t.record_failure("10.0.1.50"), 0.0)

    def test_sources_are_independent(self):
        for _ in range(3):
            self.t.record_failure("10.0.1.50")
        self.assertGreater(self.t.locked_for("10.0.1.50"), 0)
        self.assertEqual(self.t.locked_for("10.0.1.51"), 0.0,
                         "one client's failures locked out another")

    def test_success_clears_the_count(self):
        self.t.record_failure("10.0.1.50")
        self.t.record_failure("10.0.1.50")
        self.t.record_success("10.0.1.50")
        self.assertEqual(self.t.failure_count("10.0.1.50"), 0)
        self.assertEqual(self.t.record_failure("10.0.1.50"), 0.0)

    def test_prune_drops_stale_sources_only(self):
        self.t.record_failure("10.0.1.50")
        for _ in range(3):
            self.t.record_failure("10.0.1.51")
        self.now += 61
        self.t.prune()
        self.assertNotIn("10.0.1.50", self.t._failures)
        self.assertIn("10.0.1.51", self.t._failures,
                      "pruned a source that is still locked out")


@unittest.skipUnless(HAVE_TESTCLIENT, "httpx not installed")
class LoginThrottleOverHTTP(unittest.TestCase):
    """The throttle as the endpoint actually applies it."""

    def setUp(self):
        self.original = webui._throttle
        # delay=0 so the test does not pay the real per-attempt cost.
        webui._throttle = auth.LoginThrottle(limit=3, window=60, lockout=300,
                                             delay=0)
        self.client = TestClient(webui.app)

    def tearDown(self):
        webui._throttle = self.original

    def test_locks_out_after_the_limit_and_says_when(self):
        for attempt in range(3):
            res = self.client.post("/api/login", json={"password": "wrong"})
            self.assertEqual(res.status_code, 401, f"attempt {attempt + 1}")
        res = self.client.post("/api/login", json={"password": "wrong"})
        self.assertEqual(res.status_code, 429)
        self.assertIn("Retry-After", res.headers)
        self.assertGreater(int(res.headers["Retry-After"]), 0)

    def test_malformed_body_is_a_failed_attempt_not_a_crash(self):
        res = self.client.post("/api/login", content=b"not json",
                               headers={"Content-Type": "application/json"})
        self.assertEqual(res.status_code, 401)


@unittest.skipUnless(HAVE_HTTPX, "httpx not installed")
class ConcurrentLogins(unittest.IsolatedAsyncioTestCase):
    """Parallel attempts must not all slip past the limit.

    Checking the lockout before awaiting the request body let every parked
    request see a clean record, because none of them had recorded its failure
    yet. An attacker opening connections in parallel then got as many guesses
    as the listen backlog allowed, whatever the limit said.
    """

    LIMIT = 3
    BURST = 20

    async def asyncSetUp(self):
        self.original_throttle = webui._throttle
        self.original_verify = auth.verify_password
        # ASGITransport hands the whole body over at once, so
        # `await request.json()` never actually suspends and the requests run
        # to completion one at a time: the race cannot appear. Over a real
        # socket the body arrives in its own packet and the await does
        # suspend, which is what this reproduces. Without the forced yield
        # this test passes with or without the fix, and so proves nothing.
        self.original_json = StarletteRequest.json
        original_json = self.original_json

        async def suspending_json(request):
            await asyncio.sleep(0)
            return await original_json(request)

        StarletteRequest.json = suspending_json
        webui._throttle = auth.LoginThrottle(limit=self.LIMIT, window=60,
                                             lockout=300, delay=0)
        self.verify_calls = 0

        def counting_verify(password):
            self.verify_calls += 1
            return False

        auth.verify_password = counting_verify

    async def asyncTearDown(self):
        webui._throttle = self.original_throttle
        auth.verify_password = self.original_verify
        StarletteRequest.json = self.original_json

    async def test_burst_reaches_the_password_check_only_limit_times(self):
        transport = httpx.ASGITransport(app=webui.app)
        async with httpx.AsyncClient(transport=transport,
                                     base_url="http://testserver") as client:
            responses = await asyncio.gather(*[
                client.post("/api/login", json={"password": f"guess{i}"})
                for i in range(self.BURST)
            ])

        codes = [r.status_code for r in responses]
        self.assertEqual(
            self.verify_calls, self.LIMIT,
            f"{self.verify_calls} of {self.BURST} concurrent attempts reached "
            f"the password check; the limit is {self.LIMIT}",
        )
        self.assertEqual(codes.count(401), self.LIMIT)
        self.assertEqual(codes.count(429), self.BURST - self.LIMIT)


if __name__ == "__main__":
    unittest.main()
