"""Tests for the DNS blocking counters.

Run from the repo root on a workstation (not on the appliance):

    python3 -m unittest discover -s tests -v

Nothing here touches /var/lib or the journal: the database goes to a temporary
directory and journal lines are supplied as literals, copied from real output
on the appliance so the parser is tested against the format it will actually
meet.

Two things these tests exist to protect:

  - No domain, IP, MAC or hostname is ever written to the counter database.
    That is what makes it safe to keep these aggregates forever while the logs
    they came from are kept 30 days.
  - A counter that silently stops moving looks exactly like a quiet network,
    so health() must notice when the numbers have stopped meaning anything.
"""

import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from bardcastle import dns_stats as st  # noqa: E402

# Verbatim from `journalctl -u dnsmasq -o short-iso` on the appliance.
REAL_LINES = [
    "2027-01-02T03:06:10+0000 bardcastle-fw dnsmasq[4106393]: query[A] analytics.tiktok.com from 10.0.1.50",
    "2027-01-02T03:06:10+0000 bardcastle-fw dnsmasq[4106393]: config analytics.tiktok.com is NXDOMAIN",
    "2027-01-02T03:06:11+0000 bardcastle-fw dnsmasq[4106393]: query[A] github.com from 10.0.1.50",
    "2027-01-02T03:06:11+0000 bardcastle-fw dnsmasq[4106393]: reply github.com is 192.0.2.10",
    "2027-01-02T03:06:12+0000 bardcastle-fw dnsmasq[4106393]: query[AAAA] ssl.gstatic.com from 10.0.1.51",
    "2027-01-02T03:06:12+0000 bardcastle-fw dnsmasq[4106393]: cached ssl.gstatic.com is 2001:db8::1",
    "-- cursor: s=efe9ef47e3504b868e20b2a89ddf25f4;i=523f6a8;b=b3f622f5",
]


class BlockClassification(unittest.TestCase):
    """dnsmasq answers NXDOMAIN from config for more than ad blocking."""

    def test_an_ad_domain_counts(self):
        self.assertTrue(st.counts_as_block("ads.yahoo.com"))

    def test_reverse_lookups_do_not_count(self):
        """bogus-priv and local reverse zones answer from config too."""
        self.assertFalse(st.counts_as_block("143.1.0.10.in-addr.arpa"))
        self.assertFalse(st.counts_as_block("1.0.0.0.ip6.arpa"))

    def test_the_sites_own_domain_does_not_count(self):
        """A typo'd local hostname is not a blocked tracker."""
        self.assertFalse(st.counts_as_block("typo.example.test", "example.test"))
        self.assertFalse(st.counts_as_block("example.test", "example.test"))

    def test_a_lookalike_of_the_local_domain_still_counts(self):
        """Suffix matching must be on a label boundary, not a substring."""
        self.assertTrue(st.counts_as_block("notexample.test", "example.test"))

    def test_trailing_dots_and_case_are_normalised(self):
        self.assertFalse(st.counts_as_block("4.3.2.1.IN-ADDR.ARPA."))
        self.assertFalse(st.counts_as_block("Host.Example.Test.", "example.test"))

    def test_empty_names_do_not_count(self):
        self.assertFalse(st.counts_as_block(""))
        self.assertFalse(st.counts_as_block("."))


class Tally(unittest.TestCase):
    def test_real_journal_lines_are_parsed(self):
        result = st.tally(REAL_LINES)
        hours = result["hours"]
        self.assertEqual(list(hours), ["2027-01-02T03"])
        self.assertEqual(hours["2027-01-02T03"]["blocked"], 1)
        self.assertEqual(hours["2027-01-02T03"]["queries"], 3)

    def test_the_cursor_line_is_not_counted_as_a_log_line(self):
        result = st.tally(REAL_LINES)
        self.assertEqual(result["read"], len(REAL_LINES) - 1)

    def test_lines_are_bucketed_by_their_own_timestamp(self):
        lines = [
            "2027-01-02T01:05:00+0000 h dnsmasq[1]: config a.example is NXDOMAIN",
            "2027-01-02T02:05:00+0000 h dnsmasq[1]: config b.example is NXDOMAIN",
            "2027-01-02T02:55:00+0000 h dnsmasq[1]: config c.example is NXDOMAIN",
        ]
        hours = st.tally(lines)["hours"]
        self.assertEqual(hours["2027-01-02T01"]["blocked"], 1)
        self.assertEqual(hours["2027-01-02T02"]["blocked"], 2)

    def test_reverse_lookups_are_read_but_not_counted(self):
        lines = ["2027-01-02T03:00:00+0000 h dnsmasq[1]: "
                 "config 143.1.0.10.in-addr.arpa is NXDOMAIN"]
        result = st.tally(lines)
        self.assertEqual(result["matched"], 1, "the line should be recognised")
        self.assertEqual(result["hours"]["2027-01-02T03"]["blocked"], 0,
                         "but it is not an ad block")

    def test_unrecognised_lines_are_counted_as_read_only(self):
        """Used by health(): read but nothing matched means the format moved."""
        result = st.tally(["2027-01-02T03:00:00+0000 h dnsmasq[1]: started, "
                           "version 2.90 cachesize 1000"])
        self.assertEqual(result["read"], 1)
        self.assertEqual(result["matched"], 0)


class Database(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = Path(self.dir.name) / "stats.db"

    def tearDown(self):
        self.dir.cleanup()

    def test_schema_is_created_on_first_open(self):
        conn = st.connect(self.db)
        names = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        self.assertIn("hourly", names)
        self.assertIn("meta", names)

    def test_counts_accumulate_rather_than_overwrite(self):
        """The whole point of an upsert: a second sample in the same hour adds."""
        conn = st.connect(self.db)
        st.record(conn, {"2027-01-02T03": {"blocked": 5, "queries": 10}})
        st.record(conn, {"2027-01-02T03": {"blocked": 3, "queries": 7}})
        row = conn.execute("SELECT blocked, queries FROM hourly").fetchone()
        conn.close()
        self.assertEqual((row[0], row[1]), (8, 17))

    def test_totals_and_rates(self):
        conn = st.connect(self.db)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        st.record(conn, {f"{today}T03": {"blocked": 25, "queries": 75}})
        st.record(conn, {"2020-01-01T03": {"blocked": 100, "queries": 100}})
        conn.close()

        data = st.stats_data(self.db)
        self.assertEqual(data["today_blocked"], 25)
        self.assertEqual(data["today_rate"], 25.0, "25 of 100 seen")
        self.assertEqual(data["total_blocked"], 125)
        self.assertEqual(data["total_queries"], 175)

    def test_rate_is_zero_rather_than_a_divide_by_zero(self):
        conn = st.connect(self.db)
        st.record(conn, {"2027-01-02T03": {"blocked": 0, "queries": 0}})
        conn.close()
        self.assertEqual(st.stats_data(self.db)["total_rate"], 0.0)

    def test_absent_database_is_reported_not_crashed(self):
        data = st.stats_data(Path(self.dir.name) / "nope.db")
        self.assertFalse(data["available"])

    def test_daily_rollup_is_oldest_first(self):
        conn = st.connect(self.db)
        for day in ("2027-01-01", "2027-01-02", "2027-01-03"):
            st.record(conn, {f"{day}T03": {"blocked": 1, "queries": 1}})
        conn.close()
        days = [r["day"] for r in st.stats_data(self.db)["daily"]]
        self.assertEqual(days, sorted(days), "charts read left to right")

    def test_database_is_not_world_readable(self):
        st.connect(self.db).close()
        self.assertEqual(self.db.stat().st_mode & 0o077, 0,
                         "counters live beside 0600 state, keep them closed")


class NothingIdentifyingIsStored(unittest.TestCase):
    """The guarantee that lets these aggregates be kept indefinitely.

    The sampler must read a domain in order to decide whether it counts, so the
    name does pass through memory. What matters is that it never lands in the
    database. This reads the file's raw bytes rather than querying it, so a new
    column or a stray meta key would be caught too.
    """

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = Path(self.dir.name) / "stats.db"

    def tearDown(self):
        self.dir.cleanup()

    def test_no_domain_ip_or_hostname_reaches_the_file(self):
        secrets = ["analytics.tiktok.com", "ssl.gstatic.com", "github.com",
                   "10.0.1.50", "10.0.1.51", "bardcastle-fw"]
        conn = st.connect(self.db)
        st.record(conn, st.tally(REAL_LINES)["hours"])
        st._meta_set(conn, "cursor", "s=efe9ef47;i=523f6a8")
        conn.close()

        raw = self.db.read_bytes()
        for wal in (self.db.with_suffix(".db-wal"), self.db.with_suffix(".db-shm")):
            if wal.exists():
                raw += wal.read_bytes()
        for secret in secrets:
            self.assertNotIn(secret.encode(), raw,
                             f"{secret!r} was written to the counter database")

    def test_the_schema_has_no_column_that_could_hold_one(self):
        conn = st.connect(self.db)
        columns = set()
        for table in ("hourly", "meta"):
            for row in conn.execute(f"PRAGMA table_info({table})"):
                columns.add(row[1].lower())
        conn.close()
        for forbidden in ("domain", "name", "client", "ip", "mac", "host",
                          "hostname", "address"):
            self.assertNotIn(forbidden, columns,
                             f"a '{forbidden}' column would store identity")


class Health(unittest.TestCase):
    def test_silence_is_reported(self):
        self.assertIsNotNone(st.health({"available": False}))

    def test_a_stale_sample_is_reported(self):
        old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        warning = st.health({"available": True, "last_sample": old,
                             "last_sample_read": 10, "last_sample_matched": 10})
        self.assertIn("minutes ago", warning)

    def test_reading_lines_but_matching_none_is_reported(self):
        """The format-drift case: a confident total that has quietly frozen."""
        now = datetime.now(timezone.utc).isoformat()
        warning = st.health({"available": True, "last_sample": now,
                             "last_sample_read": 500, "last_sample_matched": 0})
        self.assertIn("recognised none", warning)

    def test_a_rotated_cursor_is_reported(self):
        now = datetime.now(timezone.utc).isoformat()
        warning = st.health({"available": True, "last_sample": now,
                             "last_sample_read": 10, "last_sample_matched": 10,
                             "cursor_gaps": 2})
        self.assertIn("gap", warning)

    def test_healthy_counters_say_nothing(self):
        now = datetime.now(timezone.utc).isoformat()
        self.assertIsNone(st.health({"available": True, "last_sample": now,
                                     "last_sample_read": 10,
                                     "last_sample_matched": 10,
                                     "cursor_gaps": 0}))


class CronSchedule(unittest.TestCase):
    """The counters only mean anything if something is sampling."""

    def test_the_sampler_is_scheduled_alongside_the_refresh(self):
        from bardcastle import dns_blocking as db
        import tempfile as tf
        with tf.TemporaryDirectory() as d:
            original = db.CRON_FILE
            db.CRON_FILE = Path(d) / "bardcastle-dns-block"
            try:
                db.setup_cron()
                content = db.CRON_FILE.read_text()
            finally:
                db.CRON_FILE = original
        self.assertIn("dnsblock update --quiet", content)
        self.assertIn("dnsblock sample --quiet", content)
        self.assertIn(f"*/{st.SAMPLE_INTERVAL_MINUTES} * * * *", content)


if __name__ == "__main__":
    unittest.main()
