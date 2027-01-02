"""Tests for the journald retention policy.

Run from the repo root on a workstation (not on the appliance):

    python3 -m unittest discover -s tests -v

`journald_conf` is pure so the policy can be checked without systemd. What
these tests exist to protect is the age cap: a size cap alone is not a
retention policy, because the retained window then becomes however long the
logs take to fill rather than a number anyone chose. With DNS query logging on,
that window is full per-device browsing history, so losing `MaxRetentionSec`
is a privacy regression that nothing else would catch.
"""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from bardcastle import monitoring  # noqa: E402


def parse(text: str) -> dict:
    """Parse the rendered drop-in into a key/value map."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("[") or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        out[key] = value
    return out


class JournaldRetention(unittest.TestCase):
    def test_age_cap_is_present_by_default(self):
        """The whole point of the change: an unconfigured box still ages logs out."""
        conf = parse(monitoring.journald_conf({}))
        self.assertEqual(conf["MaxRetentionSec"], "30d")

    def test_size_cap_is_still_present(self):
        """The age cap must not have replaced the disk guard."""
        conf = parse(monitoring.journald_conf({}))
        self.assertEqual(conf["SystemMaxUse"], "500M")

    def test_storage_is_persistent(self):
        conf = parse(monitoring.journald_conf({}))
        self.assertEqual(conf["Storage"], "persistent")

    def test_both_caps_are_config_driven(self):
        conf = parse(monitoring.journald_conf(
            {"monitoring": {"journal_max_use": "16G",
                            "journal_max_retention": "7d"}}))
        self.assertEqual(conf["SystemMaxUse"], "16G")
        self.assertEqual(conf["MaxRetentionSec"], "7d")

    def test_raising_the_size_cap_does_not_drop_the_age_cap(self):
        """The live appliance runs 16G. Raising disk must not mean keeping forever."""
        conf = parse(monitoring.journald_conf(
            {"monitoring": {"journal_max_use": "16G"}}))
        self.assertEqual(conf["SystemMaxUse"], "16G")
        self.assertEqual(conf["MaxRetentionSec"], "30d")

    def test_age_cap_can_be_disabled_deliberately(self):
        """An empty value is the documented escape hatch, and must be explicit."""
        conf = parse(monitoring.journald_conf(
            {"monitoring": {"journal_max_retention": ""}}))
        self.assertNotIn("MaxRetentionSec", conf)
        self.assertEqual(conf["SystemMaxUse"], "500M")

    def test_missing_and_null_monitoring_sections_are_equivalent(self):
        """A 'monitoring:' key with nothing under it parses as None, not {}."""
        self.assertEqual(monitoring.journald_conf({}),
                         monitoring.journald_conf({"monitoring": None}))

    def test_output_is_a_valid_single_section_ini(self):
        text = monitoring.journald_conf({})
        self.assertTrue(text.startswith("[Journal]\n"))
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(text.count("[Journal]"), 1)

    def test_documented_default_matches_the_constant(self):
        """config.yaml and README quote 30d; drift between them is the bug."""
        self.assertEqual(monitoring.DEFAULT_JOURNAL_RETENTION, "30d")
        self.assertEqual(monitoring.DEFAULT_JOURNAL_MAX_USE, "500M")
        for path in ("config.yaml", "README.md"):
            text = (REPO_ROOT / path).read_text()
            self.assertIn("journal_max_retention", text,
                          f"{path} does not document the age cap")
            self.assertIn("30d", text, f"{path} does not quote the 30d default")


class StaleRetentionClaims(unittest.TestCase):
    """The old 100 MB figure was wrong by 160x and appeared in three places.

    A comment that understates what is retained is how a privacy decision gets
    made on bad information, so the wrong number is pinned out of the tree.
    """

    def test_no_file_claims_a_100mb_journal_cap(self):
        for path in ("templates/dnsmasq.conf.j2", "docs/install-guide.md",
                     "README.md"):
            text = (REPO_ROOT / path).read_text()
            for claim in ("100MB", "100 MB"):
                self.assertNotIn(
                    claim, text,
                    f"{path} still claims a {claim} journal cap")

    def test_query_logging_comment_names_what_it_retains(self):
        """Whoever reads that switch should see the cost, not just the benefit."""
        text = (REPO_ROOT / "templates/dnsmasq.conf.j2").read_text()
        self.assertIn("log-queries", text)
        self.assertIn("client IP", text)
        self.assertIn("journal_max_retention", text)


if __name__ == "__main__":
    unittest.main()
