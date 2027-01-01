"""Tests for DNS ad and tracker blocking.

Run from the repo root on a workstation (not on the appliance):

    python3 -m unittest discover -s tests -v

stdlib unittest, and nothing here touches /var/lib, /etc or the network: the
module's paths are redirected to a temporary directory where a test needs to
write. The one thing these tests exist to protect is the rule that no line of
downloaded text ever reaches dnsmasq configuration unexamined.
"""

import queue
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from bardcastle import dns_blocking as db  # noqa: E402


class DomainValidation(unittest.TestCase):
    def test_accepts_ordinary_names(self):
        for name in ("example.com", "ads.example.com", "a.b.c.d.example.co.uk",
                     "xn--80ak6aa92e.com", "my-site.example.org", "1up.example.net"):
            with self.subTest(name=name):
                self.assertTrue(db.is_valid_domain(name))

    def test_rejects_anything_that_could_break_the_config(self):
        bad = [
            "", " ", "localhost", "com",               # no dot / bare TLD
            ".example.com", "example.com.",            # leading or trailing dot
            "-example.com", "example-.com",            # hyphen at a label edge
            "exa mple.com", "example.com/path",        # space, slash
            "example.com/", "/example.com/",           # slashes end a directive
            "exam:ple.com", "example.com#frag",
            "192.168.1.1", "10.0.0.1",                 # addresses, not names
            "a" * 64 + ".com",                         # label over 63
            ("a" * 60 + ".") * 5 + "com",              # name over 253
            "exam\nple.com", "example\t.com",          # newline ends a line
        ]
        for name in bad:
            with self.subTest(name=name):
                self.assertFalse(db.is_valid_domain(name), f"accepted {name!r}")


class ListParsing(unittest.TestCase):
    def test_reads_every_published_format(self):
        text = "\n".join([
            "server=/dnsmasq-style.example/",
            "local=/local-style.example/",
            "address=/address-style.example/0.0.0.0",
            "0.0.0.0 hosts-style.example",
            "127.0.0.1 hosts-loopback.example",
            "||adblock-style.example^",
            "plain-domain.example",
            "trailing-comment.example # why this is here",
            "# a comment",
            "! an adblock comment",
            "",
        ])
        domains, _ = db._parse_list(text)
        self.assertEqual(domains, {
            "dnsmasq-style.example", "local-style.example",
            "address-style.example", "hosts-style.example",
            "hosts-loopback.example", "adblock-style.example",
            "plain-domain.example", "trailing-comment.example",
        })

    def test_rejected_lines_are_counted_not_silently_dropped(self):
        domains, rejected = db._parse_list(
            "good.example\nnot a domain\n192.168.1.1\n")
        self.assertEqual(domains, {"good.example"})
        self.assertEqual(rejected, 2)

    def test_downloaded_directives_cannot_reach_the_config(self):
        """The core guarantee: a list is a source of names, not of directives.

        Every line below is either a dnsmasq directive that would change
        behaviour, or a value crafted to close the slash-delimited domain in
        `local=/<domain>/` and append something after it.
        """
        hostile = "\n".join([
            "log-queries",
            "dhcp-range=10.0.0.5,10.0.0.9,1h",
            "server=192.0.2.1",
            "no-resolv",
            "conf-file=/etc/shadow",
            "address=/ok.example/10.0.0.1",
            # Literal backslash-n, not a newline: the threat is an escape
            # smuggled inside one line, since the parser is line-based.
            "evil.example/\\nlog-facility=/tmp/pwned",
            "a.example/ \\nserver=/b.example/9.9.9.9",
            "../../etc/passwd",
            "$(reboot)",
            "`id`",
            "x.example; log-queries",
        ])
        domains, _ = db._parse_list(hostile)
        # Only the one line that genuinely names a domain survives.
        self.assertEqual(domains, {"ok.example"})

        conf = db.render_conf(domains, set(), "test", ["1.1.1.1"])
        directives = {line.split("=", 1)[0]
                      for line in conf.splitlines()
                      if line and not line.startswith("#")}
        self.assertEqual(directives, {"local"},
                         f"unexpected directive in generated config: {directives}")

    def test_every_rendered_domain_is_revalidated(self):
        domains, _ = db._parse_list("\n".join([
            "valid.example", "0.0.0.0 alsovalid.example",
        ]))
        conf = db.render_conf(domains, set(), "test", ["1.1.1.1"])
        for line in conf.splitlines():
            if line.startswith("local=/"):
                name = line[len("local=/"):-1]
                self.assertTrue(db.is_valid_domain(name), f"emitted {name!r}")


class AllowAndNeverBlock(unittest.TestCase):
    CONFIG = {
        "network": {"domain": "house.example", "router_name": "router"},
        "dns": {"upstream_dns_1": "1.1.1.1", "upstream_dns_2": "9.9.9.9"},
    }

    def test_local_names_are_never_blocked(self):
        names = db.never_block(self.CONFIG)
        self.assertIn("house.example", names)
        self.assertIn("router.house.example", names)
        self.assertIn("vpn", names)
        self.assertIn("localhost", names)

    def test_list_download_hosts_are_never_blocked(self):
        """Blocking these would make the next update fail and freeze the list."""
        names = db.never_block(self.CONFIG)
        for preset in db.PRESETS.values():
            host = preset["url"].split("/")[2].lower()
            with self.subTest(host=host):
                self.assertTrue(db._covered_by(host, names),
                                f"{host} is not protected")

    def test_subdomains_are_covered_by_a_parent(self):
        parents = {"example.com"}
        self.assertTrue(db._covered_by("example.com", parents))
        self.assertTrue(db._covered_by("ads.example.com", parents))
        self.assertTrue(db._covered_by("a.b.c.example.com", parents))
        self.assertFalse(db._covered_by("notexample.com", parents))
        self.assertFalse(db._covered_by("example.com.evil.net", parents))

    def test_allowed_domains_get_an_explicit_upstream(self):
        conf = db.render_conf({"ads.example.com"}, {"good.example.com"},
                              "test", ["1.1.1.1", "9.9.9.9"])
        self.assertIn("server=/good.example.com/1.1.1.1", conf)
        self.assertIn("server=/good.example.com/9.9.9.9", conf)
        self.assertIn("local=/ads.example.com/", conf)


class SizeSanity(unittest.TestCase):
    def test_a_tiny_list_is_refused(self):
        ok, why = db._size_ok(12, None)
        self.assertFalse(ok)
        self.assertIn("minimum", why)

    def test_a_first_run_of_normal_size_is_accepted(self):
        ok, _ = db._size_ok(70_000, None)
        self.assertTrue(ok)

    def test_a_sudden_shrink_is_refused(self):
        ok, why = db._size_ok(20_000, 70_000)
        self.assertFalse(ok)
        self.assertIn("shrink", why)

    def test_a_sudden_jump_is_refused(self):
        ok, why = db._size_ok(300_000, 70_000)
        self.assertFalse(ok)
        self.assertIn("jump", why)

    def test_normal_drift_is_accepted(self):
        for count in (66_000, 70_000, 84_000):
            with self.subTest(count=count):
                ok, _ = db._size_ok(count, 70_000)
                self.assertTrue(ok)


class AtomicWrite(unittest.TestCase):
    def test_no_temporary_file_exists_in_the_conf_dir_mid_write(self):
        """dnsmasq reads every file in its conf-dir, not only *.conf, so a
        half-written temporary file beside the real one would be parsed as
        configuration at the next restart.

        Checking the directory after the write proves nothing: the rename has
        already removed the temporary either way. The listing is captured at
        the moment of the rename instead, which is the only window in which
        the temporary exists.
        """
        seen = []
        real_replace = db.os.replace

        def watching_replace(src, dst):
            seen.append(sorted(p.name for p in Path(dst).parent.iterdir()))
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as tmp:
            conf_dir = Path(tmp) / "dnsmasq.d"
            conf_dir.mkdir()
            target = conf_dir / "bardcastle-dns-block.conf"
            db.os.replace = watching_replace
            try:
                db._atomic_write(target, "local=/example.com/\n")
            finally:
                db.os.replace = real_replace

            self.assertEqual(target.read_text(), "local=/example.com/\n")
            self.assertEqual(len(seen), 1,
                             "the write did not go through os.replace")
            self.assertEqual(seen[0], [],
                             f"a temporary file was in the conf-dir during "
                             f"the write: {seen[0]}")

    def test_replaces_an_existing_file_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf_dir = Path(tmp) / "dnsmasq.d"
            conf_dir.mkdir()
            target = conf_dir / "x.conf"
            db._atomic_write(target, "first\n")
            db._atomic_write(target, "second\n")
            self.assertEqual(target.read_text(), "second\n")
            self.assertEqual(len(list(conf_dir.iterdir())), 1)


class OperatorFiles(unittest.TestCase):
    def test_invalid_entries_in_an_operator_file_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allow.txt"
            path.write_text("\n".join([
                "# a comment",
                "good.example",
                "  spaced.example  ",
                "UPPER.EXAMPLE",
                "not a domain",
                "log-queries",
                "",
            ]))
            self.assertEqual(db.read_domain_file(path),
                             {"good.example", "spaced.example", "upper.example"})

    def test_a_missing_file_is_empty_not_an_error(self):
        self.assertEqual(db.read_domain_file(Path("/nonexistent/allow.txt")), set())


class DnsSelfCheck(unittest.TestCase):
    """The self-check is what decides whether an update is rolled back, so it
    is tested against a real socket rather than mocked out."""

    def _serve_once(self, rcode: int, ready: "queue.Queue") -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        ready.put(sock.getsockname()[1])
        sock.settimeout(5)
        try:
            data, addr = sock.recvfrom(512)
            query_id = struct.unpack(">H", data[:2])[0]
            flags = 0x8180 | rcode
            reply = struct.pack(">HHHHHH", query_id, flags, 1, 0, 0, 0) + data[12:]
            sock.sendto(reply, addr)
        except socket.timeout:
            pass
        finally:
            sock.close()

    def _ask(self, rcode: int):
        ready: "queue.Queue" = queue.Queue()
        thread = threading.Thread(target=self._serve_once, args=(rcode, ready))
        thread.start()
        port = ready.get(timeout=5)
        try:
            return db.dns_rcode("example.com", server="127.0.0.1",
                                timeout=3.0, port=port)
        finally:
            thread.join(timeout=6)

    def test_reads_noerror(self):
        self.assertEqual(self._ask(0), 0)

    def test_reads_nxdomain(self):
        self.assertEqual(self._ask(3), 3)

    def test_no_answer_is_none_not_an_exception(self):
        # Nothing is listening on this port.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        self.assertIsNone(db.dns_rcode("example.com", server="127.0.0.1",
                                       timeout=0.5, port=port))


if __name__ == "__main__":
    unittest.main()
