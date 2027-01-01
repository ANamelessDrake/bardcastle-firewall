"""Run a dashboard app on sockets systemd has already bound.

The dashboard used to bind 0.0.0.0, which includes the WAN interface, and
nothing but an nftables rule kept the internet off it. One mistake in the
ruleset would have published it. It now listens only on the addresses named in
the socket unit's drop-in (the LAN address and the VPN server address), so the
WAN port is closed in the kernel whatever the firewall says.

Why a launcher rather than `uvicorn --host`: uvicorn takes one --host and one
--fd, and the dashboard needs two addresses. uvicorn.Server.run() does accept a
list of already-bound sockets, which is what this passes it.

Usage:
    serve.py app:app [--ssl-keyfile F --ssl-certfile F]      # under systemd
    serve.py app:app --bind 127.0.0.1:8443 [...]             # by hand

Under systemd the sockets come from the socket unit (LISTEN_FDS). With --bind
it binds them itself, for running the service by hand during development.
"""

import argparse
import os
import socket
import sys

import uvicorn

# systemd passes its sockets as consecutive fds starting here (sd_daemon.h).
SD_LISTEN_FDS_START = 3

# IP_FREEBIND lets a socket bind an address that does not exist yet, which the
# VPN server address does not until wg0 comes up. The socket module does not
# expose the constant; the value is from <linux/in.h> and is stable ABI.
IP_FREEBIND = 15


def systemd_sockets() -> list[socket.socket]:
    """Sockets handed over by systemd, or an empty list if not activated.

    LISTEN_PID is checked so an inherited environment from some other unit
    cannot make this process adopt file descriptors that are not its own.
    """
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return []
    count = int(os.environ.get("LISTEN_FDS", "0") or 0)
    # family, type and proto are auto-detected from the descriptor.
    return [socket.socket(fileno=fd)
            for fd in range(SD_LISTEN_FDS_START, SD_LISTEN_FDS_START + count)]


def bind(spec: str) -> socket.socket:
    """Bind one ADDRESS:PORT for a hand-run instance."""
    host, _, port = spec.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit(f"serve.py: --bind wants ADDRESS:PORT, got {spec!r}")
    family, kind, proto, _, sockaddr = socket.getaddrinfo(
        host.strip("[]"), int(port), type=socket.SOCK_STREAM)[0]
    sock = socket.socket(family, kind, proto)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET:
        try:
            sock.setsockopt(socket.IPPROTO_IP, IP_FREEBIND, 1)
        except OSError:
            pass  # not fatal: only matters if the address is not up yet
    sock.bind(sockaddr)
    sock.listen(512)
    sock.set_inheritable(True)
    return sock


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", help="import string, e.g. app:app")
    parser.add_argument("--bind", action="append", default=[], metavar="ADDR:PORT",
                        help="bind this address (repeatable); ignored under systemd")
    parser.add_argument("--ssl-keyfile")
    parser.add_argument("--ssl-certfile")
    parser.add_argument("--log-level", default="info")
    args = parser.parse_args()

    sockets = systemd_sockets()
    source = "systemd"
    if not sockets:
        if not args.bind:
            parser.error("not socket-activated and no --bind given; "
                         "refusing to fall back to a wildcard bind")
        sockets = [bind(spec) for spec in args.bind]
        source = "self-bound"

    for sock in sockets:
        try:
            print(f"serve.py: listening on {sock.getsockname()} ({source})",
                  file=sys.stderr, flush=True)
        except OSError as exc:
            raise SystemExit(f"serve.py: fd {sock.fileno()} is not a socket: {exc}")

    config = uvicorn.Config(
        args.app,
        ssl_keyfile=args.ssl_keyfile,
        ssl_certfile=args.ssl_certfile,
        log_level=args.log_level,
        # Trusting no forwarded headers: nothing proxies this service, and
        # app.py throttles logins by the peer address.
        proxy_headers=False,
    )
    uvicorn.Server(config).run(sockets=sockets)
    return 0


if __name__ == "__main__":
    sys.exit(main())
