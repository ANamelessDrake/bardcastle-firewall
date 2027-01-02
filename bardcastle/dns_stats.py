"""Aggregate counters for DNS ad and tracker blocking.

Two retention policies live side by side here, and they are deliberately
different:

  - The raw journal is bounded by monitoring.journal_max_retention (30d).
    It holds which domain every client looked up, tagged with the client IP.
  - These aggregates are kept indefinitely. An hourly row is a few tens of
    bytes, so a decade is well under a megabyte.

Storing the numbers here is what makes it safe to keep the logs short: the
dashboard's lifetime total no longer depends on the logs still existing.

Privacy rules this module follows, and that tests enforce:

  - The only journal lines read are the ones that carry no client identity.
    A blocked answer logs `config <domain> is NXDOMAIN`; the asking client
    appears on a separate `query[A] <domain> from <ip>` line.
  - A domain name is parsed only to decide whether it counts, and is never
    written anywhere. No table has a column for a domain, an IP, a MAC or a
    hostname, and none should ever be added.

SQLite rather than a JSON file because a counter needs atomic increments: a
read-modify-write on JSON can lose an increment when the sampler and a reader
overlap. vnstat on this appliance already keeps its bandwidth counters in
SQLite, so the pattern is not new here.
"""

import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from bardcastle.utils import run_cmd

DATA_DIR = Path("/var/lib/bardcastle/dns-block")
DB_PATH = DATA_DIR / "stats.db"

# The sampler reads only what is new since the last run, so its cost does not
# grow with the journal. Five minutes keeps a crash or a reboot from losing
# much, while staying far cheaper than following the journal continuously.
SAMPLE_INTERVAL_MINUTES = 5

# Loose on the journal's own prefix (hostname and pid formatting are not ours
# to depend on), exact on dnsmasq's payload. Matching the payload strictly is
# what keeps a format change loud: it shows up as a sampler reading lines and
# counting none, which status reports rather than hides.
BLOCKED_RE = re.compile(r"\bconfig\s+(?P<name>\S+)\s+is\s+NXDOMAIN\b")
QUERY_RE = re.compile(r"\bquery\[[A-Z0-9]+\]\s+(?P<name>\S+)\s+from\s+\S+")
TS_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")

# dnsmasq answers NXDOMAIN from configuration for more than ad blocking. The
# reverse zones and the site's own domain are authoritative-by-config too, so a
# typo'd local hostname or a reverse lookup of an unleased address would
# otherwise inflate the count.
NEVER_COUNTED_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")


def _hour_key(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H")


def counts_as_block(name: str, local_domain: str | None = None) -> bool:
    """Is this NXDOMAIN-from-config an ad or tracker block?

    Pure, and the one piece of judgement in the module, so it is tested
    directly rather than only through the sampler.
    """
    if not name:
        return False
    name = name.rstrip(".").lower()
    if not name:
        return False
    for suffix in NEVER_COUNTED_SUFFIXES:
        if name.endswith(suffix) or name == suffix.lstrip("."):
            return False
    if local_domain:
        local = local_domain.strip(".").lower()
        if local and (name == local or name.endswith("." + local)):
            return False
    return True


def tally(lines, local_domain: str | None = None) -> dict:
    """Fold journal lines into per-hour counts.

    Returns {"hours": {hour_key: {"blocked": n, "queries": n}}, "read": n,
    "matched": n}. Takes an iterable so a test can hand it a list and the
    sampler can hand it a pipe.
    """
    hours: dict[str, dict[str, int]] = {}
    read = 0
    matched = 0
    fallback = _hour_key(datetime.now(timezone.utc))

    for line in lines:
        line = line.rstrip("\n")
        if not line or line.startswith("-- "):
            continue
        read += 1

        stamp = TS_RE.match(line)
        hour = stamp.group("ts")[:13] if stamp else fallback

        blocked_hit = BLOCKED_RE.search(line)
        query_hit = None if blocked_hit else QUERY_RE.search(line)
        if not blocked_hit and not query_hit:
            continue

        bucket = hours.setdefault(hour, {"blocked": 0, "queries": 0})
        if blocked_hit:
            matched += 1
            if counts_as_block(blocked_hit.group("name"), local_domain):
                bucket["blocked"] += 1
        else:
            matched += 1
            bucket["queries"] += 1

    return {"hours": hours, "read": read, "matched": matched}


def connect(path: Path | None = None) -> sqlite3.Connection:
    """Open the counter database, creating the schema when absent."""
    target = Path(path) if path else DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    fresh = not target.exists()
    conn = sqlite3.connect(str(target), timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    # WAL so a dashboard read never blocks behind the sampler's write.
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS hourly ("
        "  hour TEXT PRIMARY KEY,"
        "  blocked INTEGER NOT NULL DEFAULT 0,"
        "  queries INTEGER NOT NULL DEFAULT 0)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta ("
        "  key TEXT PRIMARY KEY,"
        "  value TEXT NOT NULL)"
    )
    if fresh:
        os.chmod(target, 0o600)
    return conn


def _meta_get(conn, key, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def _meta_set(conn, key, value):
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


def record(conn, hours: dict) -> None:
    """Add counts to the store.

    The increment is done by SQLite, not by reading a value into Python and
    writing it back, so two writers cannot lose a count between them.
    """
    for hour, counts in hours.items():
        conn.execute(
            "INSERT INTO hourly(hour, blocked, queries) VALUES(?, ?, ?) "
            "ON CONFLICT(hour) DO UPDATE SET "
            "  blocked = blocked + excluded.blocked,"
            "  queries = queries + excluded.queries",
            (hour, counts.get("blocked", 0), counts.get("queries", 0)),
        )


def _read_journal(cursor: str | None, since: str | None):
    """Return (lines, new_cursor, reseeded).

    Reads only entries after the stored cursor, so the sampler's cost tracks
    new traffic rather than journal size. A cursor the journal has already
    rotated past makes journalctl fail; that is reported as a reseed rather
    than silently restarting from the beginning, which would double count.
    """
    base = ["journalctl", "-u", "dnsmasq", "--no-pager", "-o", "short-iso",
            "--show-cursor"]
    reseeded = False
    if cursor:
        result = run_cmd(base + ["--after-cursor", cursor], check=False)
        if result.returncode != 0:
            reseeded = True
            result = run_cmd(base + ["--since", since or "now"], check=False)
    else:
        result = run_cmd(base + ["--since", since or "now"], check=False)

    if result.returncode != 0:
        return [], None, reseeded

    lines = (result.stdout or "").splitlines()
    new_cursor = None
    for line in reversed(lines):
        if line.startswith("-- cursor:"):
            new_cursor = line.split("-- cursor:", 1)[1].strip()
            break
    return lines, new_cursor, reseeded


def sample(config: dict, since: str | None = None, db_path: Path | None = None) -> dict:
    """Read new journal entries and fold them into the counters."""
    local_domain = (config.get("dns", {}) or {}).get("domain") or config.get("domain")
    conn = connect(db_path)
    try:
        cursor = _meta_get(conn, "cursor")
        lines, new_cursor, reseeded = _read_journal(cursor, since)
        result = tally(lines, local_domain)
        record(conn, result["hours"])
        if new_cursor:
            _meta_set(conn, "cursor", new_cursor)
        _meta_set(conn, "last_sample", datetime.now(timezone.utc).isoformat())
        _meta_set(conn, "last_sample_read", result["read"])
        _meta_set(conn, "last_sample_matched", result["matched"])
        if reseeded:
            gaps = int(_meta_get(conn, "cursor_gaps", 0) or 0) + 1
            _meta_set(conn, "cursor_gaps", gaps)
        blocked = sum(h["blocked"] for h in result["hours"].values())
        queries = sum(h["queries"] for h in result["hours"].values())
        return {"read": result["read"], "matched": result["matched"],
                "blocked": blocked, "queries": queries, "reseeded": reseeded}
    finally:
        conn.close()


def stats_data(db_path: Path | None = None) -> dict:
    """Totals for the CLI and the dashboard.

    Everything is derived from the one hourly table, so there is no second
    tally that can disagree with the first.
    """
    target = Path(db_path) if db_path else DB_PATH
    if not target.exists():
        return {"available": False, "reason": "no counter database yet"}

    conn = connect(target)
    try:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        total = conn.execute(
            "SELECT COALESCE(SUM(blocked), 0) AS b, COALESCE(SUM(queries), 0) AS q "
            "FROM hourly").fetchone()
        day = conn.execute(
            "SELECT COALESCE(SUM(blocked), 0) AS b, COALESCE(SUM(queries), 0) AS q "
            "FROM hourly WHERE hour LIKE ?", (today + "%",)).fetchone()
        recent = conn.execute(
            "SELECT substr(hour, 1, 10) AS day,"
            "       SUM(blocked) AS blocked, SUM(queries) AS queries "
            "FROM hourly GROUP BY substr(hour, 1, 10) "
            "ORDER BY day DESC LIMIT 14").fetchall()
        span = conn.execute(
            "SELECT MIN(hour) AS first, MAX(hour) AS last FROM hourly").fetchone()

        def rate(blocked, queries):
            seen = (blocked or 0) + (queries or 0)
            return round(100.0 * (blocked or 0) / seen, 1) if seen else 0.0

        return {
            "available": True,
            "total_blocked": total["b"],
            "total_queries": total["q"],
            "total_rate": rate(total["b"], total["q"]),
            "today_blocked": day["b"],
            "today_queries": day["q"],
            "today_rate": rate(day["b"], day["q"]),
            "daily": [
                {"day": r["day"], "blocked": r["blocked"], "queries": r["queries"]}
                for r in reversed(recent)
            ],
            "first_hour": span["first"],
            "last_hour": span["last"],
            "last_sample": _meta_get(conn, "last_sample"),
            "last_sample_read": int(_meta_get(conn, "last_sample_read", 0) or 0),
            "last_sample_matched": int(
                _meta_get(conn, "last_sample_matched", 0) or 0),
            "cursor_gaps": int(_meta_get(conn, "cursor_gaps", 0) or 0),
        }
    finally:
        conn.close()


def health(stats: dict) -> str | None:
    """Why the numbers may be wrong, in one line, or None when they are fine.

    A silent zero is the failure this guards. If dnsmasq stops logging, or the
    log format changes, the counter keeps reporting a confident total that
    simply stops moving, which looks identical to a quiet network.
    """
    if not stats.get("available"):
        return "no samples recorded yet"
    last = stats.get("last_sample")
    if last:
        try:
            age = (datetime.now(timezone.utc)
                   - datetime.fromisoformat(last)).total_seconds()
            if age > SAMPLE_INTERVAL_MINUTES * 60 * 3:
                return (f"last sample was {int(age // 60)} minutes ago; "
                        "the refresh job may not be running")
        except ValueError:
            pass
    if stats.get("last_sample_read") and not stats.get("last_sample_matched"):
        return ("the last sample read log lines but recognised none; "
                "query logging may be off or the log format may have changed")
    if stats.get("cursor_gaps"):
        return (f"{stats['cursor_gaps']} gap(s): the journal rotated past the "
                "saved position, so some counts were never seen")
    return None
