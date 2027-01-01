# Bardcastle Firewall - Web Dashboard (phase 1)

Phase 1 of the design in `docs/web-ui-design.md`: a **local** dashboard served
from the firewall on the LAN and VPN. No cloud.

Read-only for system state, which is still the rule: the firewall, the VPN, the
network and DHCP are managed from the CLI and have no write path here. The one
exception is the ad and tracker blocking switch, which exists because a control
nobody can reach from the dashboard is a control nobody uses. See "State
changes" below for how narrow that surface is.

Status: **in progress** (backend spike). See the checklist below.

## Layout

```
webui/
  backend/         FastAPI service (read-only JSON API)
    app.py         endpoints
    auth.py        password hashing, session secret, login throttle
    data.py        read-only data providers (no mutations)
    serve.py       launcher; runs the app on sockets systemd bound
    requirements.txt
  frontend/        React SPA
  systemd/         socket + service units for both ports
```

## Network exposure

The dashboard listens on the LAN address and the VPN server address, and on
nothing else. It is never bound to `0.0.0.0`, which would include the WAN
interface and leave nftables as the only thing between the dashboard and the
internet.

That is enforced by the kernel, not by the ruleset. `bardcastle-webui.socket`
and `bardcastle-webui-redirect.socket` own the binds; `install.sh` writes the
addresses into a drop-in (`addresses.conf`) read from
`/etc/bardcastle/config.yaml`, because they are site-specific and this is a
public repository. The units themselves listen on loopback only, so a missing
drop-in makes the dashboard unreachable rather than public.

systemd holding the sockets also means the service user needs no
`CAP_NET_BIND_SERVICE` to answer on 443, and the service can restart without
dropping the bind. `serve.py` adopts the handed-over descriptors; uvicorn takes
only one `--host`, and two addresses are needed.

The nftables rules for 80 and 443 stay as they are. They are now the second
layer rather than the only one.

```bash
sudo bardcastle-fw webui status        # unit states and the live bind
```

## Running the backend by hand

```bash
cd webui/backend
sudo /opt/bardcastle-webui/venv/bin/python serve.py app:app --bind 127.0.0.1:8443
# then, from the same host:
curl -s http://127.0.0.1:8443/api/authstate | python3 -m json.tool
```

`serve.py` refuses to start when given neither socket activation nor
`--bind`, rather than falling back to a wildcard bind.

## Tests

Workstation only. The appliance installs `requirements.txt` and runs no tests.

```bash
pip install -r webui/backend/requirements-dev.txt
python3 -m unittest discover -s tests -v
```

`tests/test_webui_auth.py` pins the set of endpoints reachable without a
session to exactly two, and covers the login throttle including a burst of
parallel attempts.

## Endpoints (read-only)

Every endpoint needs a logged-in session except `GET /api/authstate` and
`POST /api/login`, which the login screen itself has to reach. The list is
declared as `PUBLIC_API_ROUTES` in `app.py` and pinned by the tests.

- `GET /api/health` - liveness (authenticated; systemd already tracks the
  process, so there is nothing here worth telling a scanner)
- `GET /api/status` - interfaces + resources (RAM/load/uptime)
- `GET /api/leases` - DHCP leases
- `GET /api/firewall` - blocklist sizes + drop counters
- `GET /api/vpn` - VPN clients with per-client liveness + transfer
- `GET /api/bandwidth` - daily WAN rx/tx history (vnstat)
- `GET /api/dns` - top domains and clients from the query log (last 2h)
- `GET /api/dns/host?ip=<ip>` - one host's DNS detail: totals, top domains,
  query types, and recent queries (click a host in the UI to open this)
- `GET /api/ids` - CrowdSec active bans and recent alerts (with source country)
- `GET /api/dnsblock` - ad and tracker blocking state, with a live resolver check
- `POST /api/dnsblock/action` - the only state-changing endpoint; see below
- `GET /api/events?limit=N` - recent structured events (backlog)
- `GET /api/events/stream` - Server-Sent Events live event feed

## Install

Handled automatically at first boot (see `autoinstall/first-login-setup.sh`),
or run by hand:

```bash
sudo bash /opt/bardcastle-firewall/webui/install.sh
sudo bardcastle-fw webui set-password
```

Then browse to `https://<lan-ip>/` (accept the self-signed cert warning once).
The build machine's `build-iso.sh` compiles the SPA into the ISO, so the
appliance serves static files with no Node installed.

## State changes

`POST /api/dnsblock/action` is the only endpoint that changes anything, and it
is deliberately narrow:

- The request never contributes to a command line. It names one of five fixed
  actions (`enable`, `disable`, `pause`, `resume`, `update`) or `use-list` with
  one of four named presets, and those map to exact argument vectors in a table
  in `data.py`. Anything else is rejected before `sudo` is reached.
- Each of those commands is a separate, complete line in
  `webui/sudoers/bardcastle-web`, with no wildcards. A
  `bardcastle-fw dnsblock *` entry would grant every present and future
  subcommand, including any later one that takes a path or a URL.
- `dnsblock allow` and `dnsblock block` are **not** exposed, because they take
  an operator-supplied domain, which would need a wildcard or an entry per
  domain. They stay on the CLI; the dashboard shows those list sizes only.
- Reading the state also goes through one exact read-only entry
  (`dnsblock status --json`), rather than letting the service user read
  `state.json` (mode 0600) and the root-owned generated list.

### CSRF

Because the API now changes state, every state-changing request needs a CSRF
token. `SameSite=lax` already stops a cross-site form POST from carrying the
session cookie, but that is one browser behaviour standing between a logged-in
operator and a request that changes the house's DNS policy.

- The token is issued at login and returned by `GET /api/authstate`, so a
  session created before this existed gets one rather than silently failing.
- It is sent as `X-CSRF-Token`; `api.js` attaches it to every `POST`.
- A request whose `Origin` header does not match is refused outright, which
  costs nothing because the dashboard and its API are the same origin.
- `POST /api/logout` carries the same guard, so the rule is uniform: a `POST`
  either requires a token or is `/api/login`, which is what issues one.

## Checklist (phase 1)

- [x] Backend: FastAPI + read-only data providers.
- [x] Privilege separation: dedicated `bardcastle-web` user in
      `systemd-journal`, narrow sudoers allowlist for the root reads. No root
      network service.
- [x] Auth: session login on every endpoint but `authstate` and `login`,
      pinned by `tests/test_webui_auth.py`.
- [x] Login throttle: per-source delay and lockout on repeated failures.
- [x] TLS: HTTPS with a self-signed cert; HTTP redirects to HTTPS.
- [x] nftables rules for 80/443 on the LAN (`enp3s0`); over the VPN (`wg0`)
      only admin clients (`vpn admin NAME`) are allowed; never the WAN.
- [x] Bound to the internal addresses only, by socket units, so the WAN port
      is closed in the kernel and not only by the ruleset.
- [x] systemd socket and service units for the dashboard and the redirect.
- [x] React frontend (Vite) with panels for each endpoint.
- [x] SPA served by the API process; built into the ISO.
- [x] Reinstall-deployable: first-boot installs and enables the service.
- [x] SSE live event feed; per-client VPN liveness; DNS-query, bandwidth,
      and IDS/attacks panels.
- [x] Ad and tracker blocking panel: status with a live resolver check, on/off
      switch, pause/resume, update now, and a preset picker. The only write
      path in the API, behind CSRF and an enumerated sudoers allowlist.

## Non-goals (phase 1)

No cloud, no WAN exposure, and no write path to system state: the firewall, the
VPN, the network and DHCP stay CLI-only. The ad-blocking switch is the single,
deliberate exception, scoped as described above. See `docs/web-ui-design.md`
sections 5, 6, and 16.
