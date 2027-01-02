# DNS ad and tracker blocking

Optional, off until you turn it on. It blocks ad and tracker domains at the
resolver the firewall already runs, so a device gets an NXDOMAIN instead of the
ad server's address and never makes the connection.

## Why not Pi-hole or AdGuard Home

Both want port 53, which dnsmasq already holds, and both want ports 80 and 443,
which the dashboard already holds. Running either here means either moving
dnsmasq off DNS (losing DHCP integration and VPN client names, which are wired
through the same dnsmasq) or juggling ports. This generates dnsmasq
configuration instead: one resolver on the box, one place where DNS policy
lives, nothing new listening.

What you give up is their web UI and per-client query dashboards. The existing
dashboard's DNS panel already shows top domains and per-host queries from the
dnsmasq query log.

## How it attaches

dnsmasq runs with `--conf-dir=/etc/dnsmasq.d` (from Ubuntu's service helper),
while `bardcastle-fw dns setup` renders the main `/etc/dnsmasq.conf`. The
generated list is written to:

```
/etc/dnsmasq.d/bardcastle-dns-block.conf
```

so re-running `dns setup` cannot remove it, and removing the file cannot
corrupt the main config.

Your own lists live outside the repo and outside `/etc`, so they survive
updates, config regeneration and reinstalls:

```
/var/lib/bardcastle/dns-block/allow.txt     never block these
/var/lib/bardcastle/dns-block/block.txt     block these as well as the list
/var/lib/bardcastle/dns-block/previous.conf rollback copy, for a failed update
/var/lib/bardcastle/dns-block/paused.conf   stash, for pause and resume
/var/lib/bardcastle/dns-block/state.json    entry count, source, last update
```

## Reload is not enough, and that is measured not assumed

dnsmasq's man page says in NOTES that SIGHUP does **not** re-read the
configuration file. It re-reads hosts-format files only: `addn-hosts`,
`dhcp-hostsfile`, `hostsdir`. A new or changed conf file therefore needs a
restart, and this is why `dnsblock update` restarts rather than reloads.

Measured on dnsmasq 2.90 with 71,505 entries:

| Step | Time |
|---|---|
| `dnsmasq --test` on the generated file | 0.04 s |
| Start to answering queries | 0.09 s |
| Resident memory added | about 6 MB |

So DNS is unavailable for roughly a tenth of a second during an update, once a
night at 03:00. That is real, but it is not the several seconds a reload myth
would have saved you from.

## What an update does, in order

`bardcastle-fw dnsblock update` is designed so that no failure can leave DNS
broken. Each step must pass before the next runs:

1. **Download** over HTTPS only, to a file under `/var/lib`, with retries and
   a timeout. A non-HTTPS URL is refused outright.
2. **Parse** the file into domain names. Published lists come in several
   formats (dnsmasq, hosts, Adblock, plain); all are read, and in every case
   the *name* is extracted and revalidated. No downloaded line is ever copied
   into dnsmasq configuration, so a corrupted or crafted line cannot introduce
   a directive.
3. **Check the size**. Fewer than 1,000 domains is treated as a truncated
   transfer or an error page. Less than half, or more than three times, the
   previous count is refused as a publisher having a bad day.
4. **Apply your lists last**, so they always win: `allow.txt` and the
   never-block set remove entries, `block.txt` adds them.
5. **Syntax-check the generated file on its own** with `dnsmasq --test`.
6. **Swap it in atomically**, keeping the previous version. The temporary file
   is written outside `/etc/dnsmasq.d`, because dnsmasq reads every file in
   that directory as configuration, not only `*.conf`.
7. **Syntax-check the whole configuration** with the new file in place.
8. **Restart dnsmasq**, then **confirm DNS still answers**: the router's own
   name must resolve, and a domain from the new list must return NXDOMAIN. The
   second check is what proves the list actually loaded rather than silently
   doing nothing.

If step 7 or 8 fails, the previous list is restored, dnsmasq is restarted
again, and an event is written to `/var/log/bardcastle/events.jsonl`. If there
is no previous list, blocking is removed entirely: no blocking is recoverable,
broken DNS for the whole house is not.

The self-check sends a real DNS query over a socket rather than shelling out to
`dig`, which is not installed on the appliance. "Check that DNS still answers"
must never be skipped because a tool is missing.

## Never blocked, whatever a list says

- your local domain and the router's own name
- the `.vpn` pseudo-TLD used for VPN client names
- `localhost`, `.arpa` and the reverse-lookup zones
- the hosts the lists are downloaded from

That last one matters: if a list blocked its own download host, every future
update would fail and blocking would freeze at whatever was last loaded.

Only the exact download hosts are protected, not their registrable parents.
Protecting `githubusercontent.com` wholesale would also unblock the telemetry
subdomains under it that the chosen list blocks deliberately, silently and
with nothing in the output to say so.

## Lists

```bash
bardcastle-fw dnsblock lists
```

| Name | Domains | Notes |
|---|---|---|
| `oisd-small` | about 70,000 | Default. Ads and trackers, tuned against breakage. |
| `oisd-big` | about 200,000 | Adds malware, phishing and more trackers. |
| `hagezi-light` | about 100,000 | Smaller, least likely to break a site. |
| `hagezi-normal` | about 190,000 | Broader telemetry coverage. |

Switch with `sudo bardcastle-fw dnsblock use-list <name>`, which applies it
immediately. A `custom_url` in `config.yaml` overrides the named list.

## Commands

```bash
bardcastle-fw dnsblock lists                 # what is available
sudo bardcastle-fw dnsblock enable           # on, fetch now, schedule nightly
sudo bardcastle-fw dnsblock enable --list hagezi-light
bardcastle-fw dnsblock status                # config, live bind, live check
bardcastle-fw dnsblock test ads.example.com  # what the resolver does with a name
sudo bardcastle-fw dnsblock allow DOMAIN     # never block it
sudo bardcastle-fw dnsblock block DOMAIN     # block it as well as the list
sudo bardcastle-fw dnsblock update           # re-fetch and apply
sudo bardcastle-fw dnsblock pause            # stop blocking, keep the list
sudo bardcastle-fw dnsblock resume           # put it back
sudo bardcastle-fw dnsblock disable          # off, remove the list and the cron job
sudo bardcastle-fw dnsblock stats            # how many ads and trackers blocked
sudo bardcastle-fw dnsblock sample           # fold new log lines in (cron runs this)
```

`allow` and `block` write to the files under `/var/lib` and take effect at the
next `update`.

`sample` is normally left to cron. Run it by hand to see the counters move
without waiting up to five minutes. There is no `unallow`: remove the line from
`/var/lib/bardcastle/dns-block/allow.txt` and run `update`.

## From the dashboard

The dashboard has a panel for this, which is the same engine behind a switch:

- status, including a **live resolver query** so it reports what DNS is
  actually doing rather than what the configuration says it should do
- turn on and off, pause and resume, update now
- a preset picker

Two things it deliberately cannot do. It cannot add an always-allow or an
extra-block entry, because those take a domain name and permitting that through
`sudo` needs either a wildcard or an entry per domain; use the CLI, and the
panel shows the list sizes. And it cannot set a `custom_url`, for the same
reason.

Each control maps to one exact, complete command line in the dashboard's
sudoers allowlist, and the request selects from a fixed table rather than
contributing to a command. See `webui/README.md` for the detail.

## When something breaks

A site misbehaving after you turn this on is usually one domain, not the
feature. In order:

```bash
bardcastle-fw dnsblock test the-domain.example   # is it blocked at all?
sudo bardcastle-fw dnsblock pause                # is blocking even the cause?
```

`pause` is idempotent and stashes the list in its own file, separate from the
rollback copy, so pausing twice cannot lose it. `resume` confirms the list is
genuinely back, rather than reporting success for a restart that left nothing
blocked, and the nightly job does not run while paused.

If `pause` fixes it, find the domain (the dashboard's DNS panel shows what a
host is asking for), allow it, and resume:

```bash
sudo bardcastle-fw dnsblock allow the-domain.example
sudo bardcastle-fw dnsblock update
sudo bardcastle-fw dnsblock resume
```

An allowed name inside a blocked parent works: dnsmasq resolves the most
specific directive, so allowing `good.ads.example` lifts it back out of a
blocked `ads.example`. The allow directive is `server=/name/#`, where `#`
means "use the standard servers", so the generated file never names a resolver
and the upstreams stay defined in one place, the main config.

The never-block set is used only to *remove* entries from the block list. It
is deliberately not turned into allow directives: it contains the local domain
and the reverse zones, and `server=/<local domain>/` would forward local name
lookups upstream while `server=/in-addr.arpa/` would send every RFC1918
reverse lookup to whatever resolver it named.

To undo everything, `disable` removes the generated list and the nightly job.
Your `allow.txt` and `block.txt` are left alone, so re-enabling restores your
choices.

## Counting what was blocked

`bardcastle-fw dnsblock stats` and the dashboard both report how many ads and
trackers have been blocked. dnsmasq has no counter for this, so the numbers are
derived from its log, and the design is shaped entirely by keeping that cheap
and private.

A blocked answer logs one line:

```
config ads.yahoo.com is NXDOMAIN
```

The client that asked appears on a separate line (`query[A] ads.yahoo.com from
10.0.1.143`). The sampler reads the first kind and decides a yes or no; the
domain is never written anywhere.

| Concern | How it is handled |
|---|---|
| Cost of counting | `journalctl --after-cursor` reads only entries added since the last run, so cost tracks new traffic, not journal size. A five minute window measured 152 ms. |
| Double counting | The journald cursor is stored in the database. A cursor the journal has rotated past is reported as a gap rather than silently restarting from the beginning. |
| False positives | dnsmasq also answers NXDOMAIN from config for reverse zones and for the site's own domain. Those are excluded, so a typo'd local hostname is not counted as a blocked tracker. |
| Retention | Counts are aggregated into hourly rows in SQLite and kept indefinitely. A decade of rows is well under a megabyte. |
| Silent failure | If the log format changes or query logging is turned off, the sampler reads lines and matches none. `status` reports that rather than showing a total that has quietly frozen. |

The store is `/var/lib/bardcastle/dns-block/stats.db` (SQLite, mode 0600, via
Python's stdlib `sqlite3`, so no new dependency). vnstat on the same appliance
already keeps its bandwidth counters in SQLite.

`*/5 * * * *` in `/etc/cron.d/bardcastle-dns-block` runs the sampler. It is
installed by `dnsblock enable` alongside the nightly refresh.

## Privacy

The counters store no identity. No table has a column for a domain, an IP, a
MAC or a hostname, and a test reads the database file's raw bytes to confirm
none leaked in.

The raw journal is a different matter, and is not this feature's doing. The
appliance sets `log-queries` in `templates/dnsmasq.conf.j2`, so dnsmasq records
the domain every client looked up together with the client IP. That predates
ad blocking. What bounds it is `monitoring.journal_max_retention`, default 30
days; before that setting existed the journal was capped only by size, so the
retained window was however long the logs took to fill, which measured about 27
days and 6.3 GB.

The split is deliberate:

- **Aggregates: kept indefinitely.** Tiny, and carry no per-device detail.
- **Raw logs: 30 days.** Bounded by age, not only by size.

Keeping the numbers in a database is what makes it safe to keep the logs short:
the lifetime total no longer depends on the logs still being there.

Turning `log-queries` off removes the per-device history entirely. The counters
then report nothing, because there is no other source for them. That trade is
the operator's to make, and the comment beside the setting says so.

## Testing

```bash
python3 -m unittest discover -s tests -v          # unit tests, no network
tests/integration/dnsmasq_blocking_test.sh        # real dnsmasq, in a container
```

The integration test runs against dnsmasq 2.90, the version the appliance has
today, and 2.91, the version `noble-updates` will upgrade it to. It asserts
that a blocked apex and a deep subdomain both return NXDOMAIN with no wildcard
in the configuration, that an allowed name inside a blocked parent resolves to
the answer the upstream gave, and that unrelated names still resolve.
