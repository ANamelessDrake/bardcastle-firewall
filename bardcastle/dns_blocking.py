"""DNS-level ad and tracker blocking, served by the existing dnsmasq.

No second resolver: Pi-hole and AdGuard Home would both contend with dnsmasq
for port 53 and with the dashboard for 80 and 443. This generates dnsmasq
configuration instead, so there is one resolver on the box and one place where
DNS policy lives.

How it attaches
---------------
dnsmasq runs with `--conf-dir=/etc/dnsmasq.d`, while `dns setup` renders the
main `/etc/dnsmasq.conf`. Writing the generated list into the conf-dir means it
survives every re-render of the main file, which is the whole reason the
operator's allow and block lists live under /var/lib and not in the repo.

Reload is not enough
--------------------
dnsmasq's man page is explicit in NOTES: SIGHUP does **not** re-read the
configuration file. It re-reads hosts-format files only (`addn-hosts`,
`dhcp-hostsfile`, `hostsdir`). A new or changed conf file therefore needs a
restart. Measured on dnsmasq 2.90 with 71,505 entries: `--test` 0.04s, and
0.09s from start to answering queries, so the gap is short but it is real and
this module does not pretend a reload would do.

Failure policy
--------------
Every path here prefers stale blocking, or no blocking, over broken DNS. An
update that cannot be validated leaves the previous list in place; one that
validates but breaks resolution is rolled back and the daemon restarted again.
"""

import json
import os
import random
import re
import socket
import struct
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import click

from bardcastle import dns_stats
from bardcastle.events import emit_event
from bardcastle.utils import load_config, run_cmd, save_config

# Operator data: allow and block lists, rollback copy, and state. Under
# /var/lib so it survives config regeneration, package upgrades and anything
# the repo does. Never in the repo: these carry the household's own domains.
DATA_DIR = Path("/var/lib/bardcastle/dns-block")
ALLOW_FILE = DATA_DIR / "allow.txt"
BLOCK_FILE = DATA_DIR / "block.txt"
PREVIOUS_CONF = DATA_DIR / "previous.conf"
# Kept separate from PREVIOUS_CONF on purpose. Sharing one file meant a second
# pause copied the stub over the rollback copy, so resume restored the stub and
# reported success with nothing blocked.
PAUSED_CONF = DATA_DIR / "paused.conf"
STATE_FILE = DATA_DIR / "state.json"
DOWNLOAD_DIR = DATA_DIR / "downloads"

# The generated list, in dnsmasq's conf-dir.
ACTIVE_CONF = Path("/etc/dnsmasq.d/bardcastle-dns-block.conf")

CRON_FILE = Path("/etc/cron.d/bardcastle-dns-block")

# Named presets, so the list can be swapped without editing a URL. All are
# published as domain lists; none of their lines are copied into dnsmasq
# configuration verbatim (see _parse_list).
PRESETS = {
    "oisd-small": {
        "url": "https://small.oisd.nl/dnsmasq2",
        "description": "OISD Small: ads and trackers, tuned against breakage",
        "expect": 70_000,
    },
    "oisd-big": {
        "url": "https://big.oisd.nl/dnsmasq2",
        "description": "OISD Big: adds malware, phishing and more trackers",
        "expect": 200_000,
    },
    "hagezi-light": {
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/light.txt",
        "description": "Hagezi Light: a smaller list, least likely to break sites",
        "expect": 100_000,
    },
    "hagezi-normal": {
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/pro.txt",
        "description": "Hagezi Pro: broader ad, tracker and telemetry coverage",
        "expect": 190_000,
    },
}

DEFAULT_PRESET = "oisd-small"

# Sanity limits for an update. A list that arrives tiny is usually an error
# page or a truncated transfer, and one that changes size violently is usually
# the publisher having a bad day, not the internet changing overnight.
MIN_ENTRIES = 1_000
MAX_SHRINK = 0.50      # reject if under half the previous count
MAX_GROWTH = 3.00      # reject if over three times the previous count

# Domains that must answer normally whatever any list says. The local domain,
# the router's own name and the list download hosts are added at render time.
NEVER_BLOCK_BUILTIN = {
    "localhost",
    "local",
    "arpa",
    "in-addr.arpa",
    "ip6.arpa",
}

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

# Lines a published list can contain. Each is a *source* of a domain name, and
# the name is extracted, validated and re-emitted by this module. Downloaded
# text never reaches dnsmasq configuration as-is, so a crafted or corrupted
# line cannot introduce a directive.
_DNSMASQ_RE = re.compile(r"^(?:server|local|address)=/([^/]+)/")
_HOSTS_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::|::1)\s+(\S+)")
_ADBLOCK_RE = re.compile(r"^\|\|([^/^]+)[\^/]")


def _safe_url(url: str) -> str:
    """Strip anything secret-bearing before a URL is written to a file.

    A custom_url is operator-supplied and could carry credentials in the
    userinfo or a token in the query. The generated fragment in
    /etc/dnsmasq.d is world-readable, so only scheme, host and path are
    recorded.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


# --- domain handling -------------------------------------------------------

def is_valid_domain(name: str) -> bool:
    """True for something safe to put between slashes in a dnsmasq directive.

    Deliberately strict. Anything rejected here is simply not blocked, which
    is the safe direction: a bad entry that reaches the config file can take
    DNS down for the whole house at the next restart.
    """
    if not name or len(name) > 253:
        return False
    if name.startswith(".") or name.endswith("."):
        return False
    labels = name.split(".")
    if len(labels) < 2:
        return False
    if not all(_LABEL_RE.match(label) for label in labels):
        return False
    # A numeric last label means this is an address, not a name.
    if labels[-1].isdigit():
        return False
    return True


def _normalize(name: str) -> str:
    return name.strip().strip(".").lower()


def _parse_list(text: str) -> tuple[set[str], int]:
    """Extract domains from any of the published list formats.

    Returns (domains, rejected). Handles dnsmasq (`server=/x/`, `local=/x/`,
    `address=/x/...`), hosts (`0.0.0.0 x`), Adblock (`||x^`) and plain domain
    lines, plus `#` and `!` comments.
    """
    domains: set[str] = set()
    rejected = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!":
            continue

        for pattern in (_DNSMASQ_RE, _HOSTS_RE, _ADBLOCK_RE):
            match = pattern.match(line)
            if match:
                candidate = match.group(1)
                break
        else:
            # A bare domain, possibly with a trailing comment.
            candidate = line.split("#", 1)[0].split()[0] if line.split() else ""

        candidate = _normalize(candidate)
        if candidate and is_valid_domain(candidate):
            domains.add(candidate)
        else:
            rejected += 1
    return domains, rejected


def read_domain_file(path: Path) -> set[str]:
    """Read one of the operator's own lists, ignoring anything invalid."""
    if not path.exists():
        return set()
    names = set()
    for raw in path.read_text().splitlines():
        name = _normalize(raw.split("#", 1)[0])
        if name and is_valid_domain(name):
            names.add(name)
    return names


def never_block(config: dict) -> set[str]:
    """Domains that must keep resolving, whatever a list says.

    Includes the list download hosts: blocking those would make the next
    update fail and leave the blocking silently frozen.
    """
    names = set(NEVER_BLOCK_BUILTIN)
    network = config.get("network", {})
    domain = _normalize(network.get("domain", "") or "")
    if domain:
        names.add(domain)
    # The router's bare short name cannot be blocked by a list: a single
    # label is not a valid domain and _parse_list rejects it. Its FQDN can be,
    # and that is what gets protected here.
    router = _normalize(network.get("router_name", "") or "")
    if router and domain and is_valid_domain(f"{router}.{domain}"):
        names.add(f"{router}.{domain}")
    names.add("vpn")
    # Only the exact download hosts, not their registrable parents. Protecting
    # githubusercontent.com wholesale also unblocks every telemetry subdomain
    # under it that the chosen list deliberately blocks, silently and with
    # nothing in the output to say so. If a list ever blocks a download host's
    # parent the next update fails instead, which is recoverable and logged.
    for preset in PRESETS.values():
        names.add(preset["url"].split("/")[2].lower())
    return names


def compose(config: dict, domains: set[str]) -> tuple[set[str], set[str]]:
    """Decide what ends up blocked and what gets an explicit override.

    Split out from update() so it can be tested directly. The distinction it
    enforces is the one that matters: the never-block set only ever *removes*
    entries from the block list, and never becomes an allow directive.
    """
    protected = never_block(config)
    allow = read_domain_file(ALLOW_FILE)
    spared = protected | allow
    blocked = {d for d in domains if not _covered_by(d, spared)}
    blocked |= {d for d in read_domain_file(BLOCK_FILE)
                if not _covered_by(d, spared)}
    return blocked, allow


def _covered_by(name: str, parents: set[str]) -> bool:
    """True if name is one of parents or sits underneath one of them."""
    if name in parents:
        return True
    parts = name.split(".")
    return any(".".join(parts[i:]) in parents for i in range(1, len(parts)))


# --- rendering -------------------------------------------------------------

def render_conf(domains: set[str], allow: set[str], source: str) -> str:
    """Build the dnsmasq fragment.

    `local=/domain/` makes dnsmasq answer the domain and everything under it
    itself, with no upstream query, which returns NXDOMAIN because nothing is
    defined for it. That covers subdomains without a wildcard, which is what a
    hosts-format list cannot do.

    Allowed domains get `server=/name/#`, where `#` means "use the standard
    servers". dnsmasq resolves the most specific match, so this lifts a single
    name back out of a blocked parent without naming a resolver here: the
    upstreams stay defined in one place, the main config.

    `allow` must contain only the operator's own entries. The never-block set
    belongs nowhere near this: it contains the local domain and the reverse
    zones, and emitting `server=/<local domain>/` would forward local name
    lookups upstream while `server=/in-addr.arpa/` would send every RFC1918
    reverse lookup to a public resolver.
    """
    lines = [
        "# Generated by bardcastle-fw dnsblock. Do not edit.",
        "# Edits are lost on the next update; use these instead:",
        f"#   bardcastle-fw dnsblock allow <domain>   -> {ALLOW_FILE}",
        f"#   bardcastle-fw dnsblock block <domain>   -> {BLOCK_FILE}",
        f"# source: {source}",
        f"# entries: {len(domains)}",
        "",
    ]
    for name in sorted(allow):
        lines.append(f"server=/{name}/#")
    if allow:
        lines.append("")
    lines.extend(f"local=/{name}/" for name in sorted(domains))
    lines.append("")
    return "\n".join(lines)


# --- validation ------------------------------------------------------------

def _dnsmasq_syntax_ok(path: Path) -> tuple[bool, str]:
    """Check one generated fragment parses, before it is put in the conf-dir."""
    result = run_cmd(["dnsmasq", "--test", f"--conf-file={path}"], check=False)
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode == 127:
        return False, "dnsmasq binary not found"
    return result.returncode == 0, output.strip()


def _full_syntax_ok() -> tuple[bool, str]:
    """Check the whole live configuration still parses, conf-dir included."""
    result = run_cmd(["dnsmasq", "--test"], check=False)
    output = (result.stdout or "") + (result.stderr or "")
    return result.returncode == 0, output.strip()


def _size_ok(new_count: int, previous_count: int | None) -> tuple[bool, str]:
    if new_count < MIN_ENTRIES:
        return False, (f"only {new_count} valid domains, below the {MIN_ENTRIES} "
                       "minimum; treating this as a truncated or error response")
    if previous_count:
        ratio = new_count / previous_count
        if ratio < MAX_SHRINK:
            return False, (f"{new_count} domains is {ratio:.0%} of the previous "
                           f"{previous_count}; refusing a sudden shrink")
        if ratio > MAX_GROWTH:
            return False, (f"{new_count} domains is {ratio:.0%} of the previous "
                           f"{previous_count}; refusing a sudden jump")
    return True, ""


# --- DNS self-check --------------------------------------------------------

def dns_rcode(name: str, server: str = "127.0.0.1", timeout: float = 2.0,
              port: int = 53) -> int | None:
    """Query one name and return the DNS response code, or None on no answer.

    Implemented on stdlib sockets rather than shelling out to dig, because
    dig comes from a package the appliance does not install, and "check that
    DNS still answers" must never be skipped just because a tool is absent.
    RCODE 0 is NOERROR, 3 is NXDOMAIN.
    """
    query_id = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(struct.pack("B", len(part)) + part
                     for part in name.encode("idna").split(b"."))
    packet = header + qname + b"\x00" + struct.pack(">HH", 1, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, port))
        while True:
            data, _ = sock.recvfrom(4096)
            if len(data) < 12:
                continue
            reply_id, flags = struct.unpack(">HH", data[:4])
            if reply_id == query_id:
                return flags & 0x000F
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()


def _resolution_ok(config: dict, blocked_sample: str | None) -> tuple[bool, str]:
    """After a restart: is DNS answering, and did the list actually load?"""
    network = config.get("network", {})
    router = network.get("router_name") or ""
    domain = network.get("domain") or ""
    local_name = f"{router}.{domain}" if router and domain else "localhost"

    for _ in range(20):  # up to ~2s; measured start-to-answering is 0.09s
        if dns_rcode(local_name) is not None:
            break
        time.sleep(0.1)

    rcode = dns_rcode(local_name)
    if rcode is None:
        return False, f"dnsmasq did not answer a query for {local_name}"
    if rcode != 0:
        return False, (f"{local_name} returned rcode {rcode}; the router's own "
                       "name should resolve")

    if blocked_sample:
        rcode = dns_rcode(blocked_sample)
        if rcode is None:
            return False, f"no answer for the blocked sample {blocked_sample}"
        if rcode != 3:
            return False, (f"blocked sample {blocked_sample} returned rcode "
                           f"{rcode}, expected 3 (NXDOMAIN); the list did not load")
    return True, ""


# --- state -----------------------------------------------------------------

def read_state() -> dict:
    if not STATE_FILE.exists():
        return {}
    try:
        return json.loads(STATE_FILE.read_text())
    except (ValueError, OSError):
        return {}


def write_state(**fields) -> None:
    state = read_state()
    state.update(fields)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    _atomic_write(STATE_FILE, json.dumps(state, indent=2) + "\n", mode=0o600)


def _atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    """Replace a file in one step, with the temporary copy outside the conf-dir.

    dnsmasq's conf-dir is configured by suffix exclusion, not by `*.conf`, so
    every file in it is read as configuration. A half-written temporary file
    there would be parsed on the next restart. The temporary therefore lives
    in the parent directory, which is the same filesystem, so os.replace is
    still atomic.

    Not utils.write_config_file: that backs up into the repo checkout, and a
    70,000 line list regenerated nightly does not belong in backups/.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent.parent,
                               prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


# --- applying --------------------------------------------------------------

def _source_for(config: dict) -> tuple[str, str]:
    """Return (label, url) for the configured list."""
    settings = config.get("dns_blocking", {})
    custom = settings.get("custom_url")
    if custom:
        return "custom", custom
    name = settings.get("list", DEFAULT_PRESET)
    if name not in PRESETS:
        click.echo(f"Warning: unknown list '{name}'; using {DEFAULT_PRESET}.")
        name = DEFAULT_PRESET
    return name, PRESETS[name]["url"]


def _download(url: str, destination: Path) -> bool:
    """Fetch a list over HTTPS. Same curl flags as the IP blocklist feeds."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not url.lower().startswith("https://"):
        # Sanitised: a custom_url can carry credentials, and this output
        # reaches cron mail, the journal and the dashboard.
        click.echo(f"Refusing a non-HTTPS list URL: {_safe_url(url)}")
        return False
    result = run_cmd(["curl", "-fsS", "-L", "--retry", "2", "--max-time", "120",
                      "--proto", "=https", "-o", str(destination), url],
                     check=False)
    if result.returncode != 0:
        click.echo(f"Download failed (curl exit {result.returncode}); "
                   "leaving the current list in place.")
        return False
    return True


def _restore_previous(reason: str) -> None:
    """Put the previous list back and restart, or remove blocking entirely.

    Called when a new list validated on paper but broke something in practice.
    If there is no previous list to restore, blocking is removed rather than
    left in a state nobody has verified: no blocking is recoverable, broken
    DNS for the whole house is not.
    """
    if PREVIOUS_CONF.exists():
        _atomic_write(ACTIVE_CONF, PREVIOUS_CONF.read_text())
        click.echo(f"Restored the previous list: {reason}")
    else:
        ACTIVE_CONF.unlink(missing_ok=True)
        click.echo(f"Removed DNS blocking entirely: {reason}")
    run_cmd(["systemctl", "restart", "dnsmasq"], check=False)
    emit_event("blocklist_update", {
        "source": "dns", "status": "rolled_back", "reason": reason,
    })


def update(config: dict, quiet: bool = False) -> dict:
    """Refresh the blocked-domain list. Safe to run unattended.

    Ordering matters and is the point of this function: download, parse,
    validate the count, render, syntax-check the fragment alone, syntax-check
    the whole configuration with it in place, restart, then confirm DNS still
    answers and the list actually loaded. A failure at any step after the
    swap restores what was there before.
    """
    settings = config.setdefault("dns_blocking", {})
    if not settings.get("enabled"):
        if not quiet:
            click.echo("DNS blocking is disabled. Enable it with: "
                       "bardcastle-fw dnsblock enable")
        return config

    if read_state().get("paused"):
        if not quiet:
            click.echo("DNS blocking is paused; not updating. "
                       "Run 'bardcastle-fw dnsblock resume' first.")
        return config

    label, url = _source_for(config)
    download_path = DOWNLOAD_DIR / "list.txt"
    if not quiet:
        click.echo(f"Downloading {label} from {_safe_url(url)}")
    if not _download(url, download_path):
        emit_event("blocklist_update", {
            "source": "dns", "status": "failed", "reason": "download failed",
            "list": label,
        })
        return config

    try:
        text = download_path.read_text(errors="replace")
    except OSError as exc:
        click.echo(f"Could not read the downloaded list ({exc}); "
                   "leaving the current list in place.")
        return config

    domains, rejected = _parse_list(text)
    if not quiet:
        click.echo(f"Parsed {len(domains)} domains ({rejected} lines rejected).")

    state = read_state()
    ok, why = _size_ok(len(domains), state.get("entries"))
    if not ok:
        click.echo(f"Rejecting this update: {why}")
        emit_event("blocklist_update", {
            "source": "dns", "status": "failed", "reason": why, "list": label,
        })
        return config

    # The operator's lists and the never-block set are applied last, so they
    # always win over whatever the published list says.
    before = len(domains)
    domains, allow = compose(config, domains)
    if not quiet and before != len(domains):
        click.echo(f"{before - len(domains)} entries removed by the allow and "
                   f"never-block lists, local block list merged in.")

    content = render_conf(domains, allow, f"{label} ({_safe_url(url)})")

    candidate = DATA_DIR / "candidate.conf"
    _atomic_write(candidate, content)
    ok, output = _dnsmasq_syntax_ok(candidate)
    if not ok:
        click.echo(f"Generated fragment failed dnsmasq --test: {output}")
        emit_event("blocklist_update", {
            "source": "dns", "status": "failed",
            "reason": f"syntax check: {output[:200]}", "list": label,
        })
        return config

    if ACTIVE_CONF.exists():
        _atomic_write(PREVIOUS_CONF, ACTIVE_CONF.read_text())
    _atomic_write(ACTIVE_CONF, content)

    ok, output = _full_syntax_ok()
    if not ok:
        _restore_previous(f"full configuration failed dnsmasq --test: {output[:200]}")
        return config

    run_cmd(["systemctl", "restart", "dnsmasq"], check=False)
    sample = next(iter(sorted(domains)), None)
    ok, why = _resolution_ok(config, sample)
    if not ok:
        _restore_previous(why)
        return config

    # state.json is the record of what is deployed. config.yaml deliberately
    # is not updated here: a nightly job writing back a whole config it loaded
    # minutes earlier would drop any change made in between.
    write_state(entries=len(domains), list=label, url=_safe_url(url),
                updated=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                rejected=rejected, paused=False)
    if not quiet:
        click.echo(f"Active: {len(domains)} domains blocked, "
                   f"verified against {sample}.")
    emit_event("blocklist_update", {
        "source": "dns", "status": "ok", "entries": len(domains), "list": label,
    })
    return config


def enable(config: dict, list_name: str | None = None) -> dict:
    settings = config.setdefault("dns_blocking", {})
    if list_name:
        if list_name not in PRESETS:
            raise click.ClickException(
                f"Unknown list '{list_name}'. Choices: {', '.join(sorted(PRESETS))}")
        settings["list"] = list_name
    settings.setdefault("list", DEFAULT_PRESET)
    settings["enabled"] = True
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for path in (ALLOW_FILE, BLOCK_FILE):
        if not path.exists():
            path.write_text(
                "# One domain per line. Subdomains are covered automatically.\n"
                "# Survives list updates and config regeneration.\n")
            os.chmod(path, 0o644)
    save_config(config)
    setup_cron()
    click.echo(f"DNS blocking enabled with list '{settings['list']}'. "
               "Fetching it now.")
    return update(config)


def disable(config: dict) -> dict:
    settings = config.setdefault("dns_blocking", {})
    settings["enabled"] = False
    save_config(config)
    ACTIVE_CONF.unlink(missing_ok=True)
    PAUSED_CONF.unlink(missing_ok=True)
    CRON_FILE.unlink(missing_ok=True)
    write_state(paused=False, entries=0)
    run_cmd(["systemctl", "restart", "dnsmasq"], check=False)
    ok, why = _resolution_ok(config, None)
    click.echo("DNS blocking disabled." if ok
               else f"DNS blocking disabled, but check dnsmasq: {why}")
    emit_event("config_change", {"module": "dns_blocking", "action": "disable"})
    return config


PAUSE_STUB = ("# Paused by bardcastle-fw dnsblock pause.\n"
              "# Restore with: bardcastle-fw dnsblock resume\n")


def _blocked_count(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.startswith("local=/"))


def pause(config: dict) -> dict:
    """Stop blocking without losing the list or the configuration.

    For the usual case: something is broken, and the question is whether
    blocking is why. The list stays on disk so `resume` costs one restart.
    """
    if not ACTIVE_CONF.exists():
        click.echo("Nothing to pause: no list is active.")
        return config
    current = ACTIVE_CONF.read_text()
    if read_state().get("paused") or _blocked_count(current) == 0:
        click.echo("Already paused; nothing is blocked.")
        return config

    _atomic_write(PAUSED_CONF, current)
    _atomic_write(ACTIVE_CONF, PAUSE_STUB)
    run_cmd(["systemctl", "restart", "dnsmasq"], check=False)
    write_state(paused=True)
    click.echo(f"Paused. Nothing is blocked now; {_blocked_count(current)} "
               "domains are kept for resume.")
    return config


def resume(config: dict) -> dict:
    if not PAUSED_CONF.exists():
        click.echo("No paused list to restore; run an update instead.")
        return config
    stashed = PAUSED_CONF.read_text()
    count = _blocked_count(stashed)
    if count == 0:
        click.echo("The stashed list blocks nothing; run an update instead.")
        write_state(paused=False)
        return config

    _atomic_write(ACTIVE_CONF, stashed)
    ok, output = _full_syntax_ok()
    if not ok:
        _restore_previous(f"resume failed dnsmasq --test: {output[:200]}")
        return config
    run_cmd(["systemctl", "restart", "dnsmasq"], check=False)

    # Confirm it is genuinely back, rather than reporting success for a
    # restart that left nothing blocked.
    sample = next((line.split("/")[1] for line in stashed.splitlines()
                   if line.startswith("local=/")), None)
    ok, why = _resolution_ok(config, sample)
    if not ok:
        _restore_previous(f"resume left DNS unhealthy: {why}")
        return config
    write_state(paused=False)
    click.echo(f"Resumed: {count} domains blocked again.")
    return config


def add_allow(config: dict, domain: str) -> dict:
    """Never block this domain, whatever the list says."""
    return _append_to(ALLOW_FILE, domain, "allow")


def add_block(config: dict, domain: str) -> dict:
    """Block this domain in addition to the list."""
    return _append_to(BLOCK_FILE, domain, "block")


def _append_to(path: Path, domain: str, kind: str) -> dict:
    name = _normalize(domain)
    if not is_valid_domain(name):
        raise click.ClickException(f"Not a valid domain name: {domain!r}")
    existing = read_domain_file(path)
    if name in existing:
        click.echo(f"{name} is already on the {kind} list.")
        return load_config()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as handle:
        handle.write(f"{name}\n")
    click.echo(f"Added {name} to the {kind} list ({path}). "
               "Run 'bardcastle-fw dnsblock update' to apply it.")
    return load_config()


def setup_cron() -> None:
    """Nightly list refresh plus five-minutely counter sampling.

    The refresh runs at 03:00 rather than the IP blocklist's 04:00 so the two
    do not restart services in the same minute. The sampler is frequent and
    cheap: it reads only journal entries added since its last run, so its cost
    tracks new traffic rather than the size of the journal.
    """
    content = (
        "# Bardcastle-firewall: DNS blocklist refresh and counter sampling\n"
        "SHELL=/bin/bash\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        "0 3 * * * root bardcastle-fw dnsblock update --quiet "
        "> /dev/null 2>&1\n"
        # Reads only journal entries added since its last run, so the cost
        # tracks new traffic rather than journal size. Counts are aggregated
        # and kept forever; the journal they come from is kept 30 days.
        f"*/{dns_stats.SAMPLE_INTERVAL_MINUTES} * * * * root "
        "bardcastle-fw dnsblock sample --quiet > /dev/null 2>&1\n"
    )
    CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(CRON_FILE, content, mode=0o644)


def status_data(config: dict) -> dict:
    """Everything the dashboard and the CLI need, in one shape.

    The dashboard reaches this through a single exact sudoers entry
    (`dnsblock status --json`) rather than reading the files itself: state.json
    is 0600 and the generated list is root-owned, and widening either to let an
    unprivileged service read them is a worse trade than one allowlisted
    read-only command.
    """
    settings = config.get("dns_blocking", {})
    state = read_state()
    label, url = _source_for(config)

    sample = None
    if ACTIVE_CONF.exists():
        for line in ACTIVE_CONF.read_text().splitlines():
            if line.startswith("local=/"):
                sample = line.split("/")[1]
                break

    rcode = dns_rcode(sample) if sample else None
    stats = dns_stats.stats_data()
    return {
        "enabled": bool(settings.get("enabled")),
        "list": label,
        "url": _safe_url(url),
        "active": ACTIVE_CONF.exists(),
        "paused": bool(state.get("paused")),
        "entries": state.get("entries", 0),
        "updated": state.get("updated"),
        "rejected": state.get("rejected", 0),
        "allow_entries": len(read_domain_file(ALLOW_FILE)),
        "block_entries": len(read_domain_file(BLOCK_FILE)),
        "scheduled": CRON_FILE.exists(),
        "allow_file": str(ALLOW_FILE),
        "block_file": str(BLOCK_FILE),
        "presets": [
            {"name": name, "description": preset["description"],
             "expect": preset["expect"], "default": name == DEFAULT_PRESET}
            for name, preset in sorted(PRESETS.items())
        ],
        # A live query, so the dashboard reports what the resolver is doing
        # rather than what the config says it should be doing.
        "live_check": {
            "domain": sample,
            "rcode": rcode,
            "blocked": None if rcode is None else rcode == 3,
        },
        # Aggregates, kept indefinitely, so the totals outlive the 30 day log
        # retention they were derived from. "health" is why they may be wrong,
        # because a counter that silently stops moving looks exactly like a
        # quiet network.
        "stats": stats,
        "stats_health": dns_stats.health(stats),
    }


def show_status(config: dict) -> None:
    settings = config.get("dns_blocking", {})
    state = read_state()
    enabled = bool(settings.get("enabled"))
    label, url = _source_for(config)

    click.echo("\n--- DNS blocking ---")
    click.echo(f"  {'Enabled':<22} {'yes' if enabled else 'no'}")
    click.echo(f"  {'List':<22} {label}")
    if enabled:
        click.echo(f"  {'Source':<22} {_safe_url(url)}")
    click.echo(f"  {'Active config':<22} "
               f"{ACTIVE_CONF if ACTIVE_CONF.exists() else '(absent)'}")
    click.echo(f"  {'Domains blocked':<22} {state.get('entries', 0)}")
    click.echo(f"  {'Last update':<22} {state.get('updated', 'never')}")
    if state.get("paused"):
        click.echo(f"  {'Paused':<22} yes")
    click.echo(f"  {'Allow list':<22} {len(read_domain_file(ALLOW_FILE))} entries")
    click.echo(f"  {'Local block list':<22} {len(read_domain_file(BLOCK_FILE))} entries")
    click.echo(f"  {'Nightly refresh':<22} "
               f"{'03:00' if CRON_FILE.exists() else 'not scheduled'}")

    if enabled and ACTIVE_CONF.exists():
        sample = None
        for line in ACTIVE_CONF.read_text().splitlines():
            if line.startswith("local=/"):
                sample = line.split("/")[1]
                break
        if sample:
            rcode = dns_rcode(sample)
            verdict = {0: "NOERROR (not blocked!)", 3: "NXDOMAIN (blocked)"}.get(
                rcode, f"rcode {rcode}" if rcode is not None else "no answer")
            click.echo(f"  {'Live check':<22} {sample}: {verdict}")

    stats = dns_stats.stats_data()
    if stats.get("available"):
        click.echo(f"  {'Blocked today':<22} {stats['today_blocked']:,} "
                   f"({stats['today_rate']}% of queries)")
        click.echo(f"  {'Blocked all time':<22} {stats['total_blocked']:,}")
        warning = dns_stats.health(stats)
        if warning:
            click.echo(f"  {'[WARN]':<22} {warning}")
    click.echo("")


def test_domain(config: dict, domain: str) -> None:
    """Ask the live resolver what it does with one name."""
    name = _normalize(domain)
    rcode = dns_rcode(name)
    if rcode is None:
        click.echo(f"{name}: no answer from dnsmasq on 127.0.0.1")
        return
    meaning = {
        0: "NOERROR, resolves normally (not blocked)",
        3: "NXDOMAIN, blocked or does not exist",
    }.get(rcode, f"rcode {rcode}")
    click.echo(f"{name}: {meaning}")
    if ACTIVE_CONF.exists():
        blocked = f"local=/{name}/" in ACTIVE_CONF.read_text()
        click.echo(f"  present in the generated list: {'yes' if blocked else 'no'}")
