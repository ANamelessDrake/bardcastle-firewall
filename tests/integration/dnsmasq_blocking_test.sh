#!/usr/bin/env bash
# Integration test: does the generated configuration actually block, on the
# dnsmasq version the appliance runs?
#
# The unit tests check what is generated. This checks what dnsmasq does with
# it, which is a different question and the one that matters. It runs against
# Ubuntu 24.04's dnsmasq 2.90, the appliance's version, in a container, so
# nothing is installed on the workstation and the live firewall is untouched.
#
# Usage:  tests/integration/dnsmasq_blocking_test.sh [version ...]
#         (needs podman or docker)
#
# With no arguments it runs against both 2.90, the version the appliance has
# today, and 2.91, the version noble-updates will upgrade it to. Both are
# still in the Ubuntu archive; pass a version to test just one.
#
# Asserted:
#   1. a blocked apex returns NXDOMAIN
#   2. a blocked domain's deep subdomain returns NXDOMAIN, with no wildcard in
#      the configuration, which a hosts-format list cannot do
#   3. an allowed name inside a blocked parent resolves, because dnsmasq
#      matches the most specific directive, and it resolves through the
#      standard servers rather than a resolver named in the generated file
#   4. an unrelated name still resolves, so blocking has not broken DNS
#
# Exit 0 if every check holds, 1 if any failed, 2 if it could not run.

set -uo pipefail

RUNTIME=$(command -v podman || command -v docker) || {
    echo "Neither podman nor docker found." >&2; exit 2; }
IMAGE=docker.io/library/ubuntu:24.04
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
# The conf-dir must hold the generated fragment and nothing else: dnsmasq is
# run with conf-dir by suffix exclusion, so every file in it is parsed as
# configuration. Scripts and the main config live in a separate directory.
mkdir -p "$WORK/conf" "$WORK/blocklist"

# Generate the fragment with the real renderer, not a hand-written imitation.
python3 - "$REPO_ROOT" "$WORK/blocklist/bardcastle-dns-block.conf" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from bardcastle.dns_blocking import render_conf

blocked = {"ads.example", "tracker.test"}
allowed = {"good.ads.example"}
# The allow upstream is the stub resolver started inside the container.
conf = render_conf(blocked, allowed, "integration test")
Path(sys.argv[2]).write_text(conf)
print("--- generated fragment ---")
print(conf)
PY
[ $? -eq 0 ] || { echo "could not generate the fragment" >&2; exit 2; }

cat > "$WORK/conf/main.conf" <<'EOF'
# Stand-in for the appliance's /etc/dnsmasq.conf: no DHCP, no real upstream,
# and a control record so "DNS still answers" can be checked without needing
# the internet from inside a container.
port=5353
no-resolv
no-hosts
bind-interfaces
listen-address=127.0.0.1
# The standard server, which an allowed name reaches through "server=/x/#".
# On the appliance this is the real upstream list from config.yaml; here it is
# the stub below, so the test needs no internet.
server=127.0.0.1#5354
host-record=control.example,192.0.2.1
conf-dir=/blocklist
EOF

cat > "$WORK/conf/stub.conf" <<'EOF'
# Stands in for the real upstream resolvers, so an allowed name inside a
# blocked parent has something to resolve against.
port=5354
no-resolv
no-hosts
bind-interfaces
listen-address=127.0.0.1
host-record=good.ads.example,192.0.2.10
EOF

cat > "$WORK/conf/run.sh" <<'EOF'
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
want=${DNSMASQ_VERSION:-}
if [ -n "$want" ]; then
  # Pin to an exact upstream version so the result is attributable to it.
  # dnsmasq is a wrapper package; /usr/sbin/dnsmasq comes from dnsmasq-base.
  # Pinning only dnsmasq installs dnsmasq-base at the candidate version, so
  # the binary under test is the newest one and the pin does nothing.
  pkg=$(apt-cache madison dnsmasq-base | awk -F"|" -v v="$want" \
          'index($2, v) {gsub(/ /,"",$2); print $2; exit}')
  [ -n "$pkg" ] || { echo "dnsmasq-base $want is not in the archive" >&2; exit 2; }
  apt-get install -y -qq --no-install-recommends --allow-downgrades \
    "dnsmasq-base=$pkg" "dnsmasq=$pkg" dnsutils >/dev/null 2>&1 \
    || apt-get install -y -qq --no-install-recommends --allow-downgrades \
       "dnsmasq-base=$pkg" dnsutils >/dev/null 2>&1
else
  apt-get install -y -qq --no-install-recommends dnsmasq dnsutils >/dev/null 2>&1
fi
command -v dnsmasq >/dev/null || { echo "dnsmasq did not install" >&2; exit 2; }

version=$(dnsmasq --version | head -1)
echo "$version"
if [ -n "$want" ] && ! echo "$version" | grep -q "$want"; then
  echo "WARNING: wanted $want but got: $version"
fi

echo "--- syntax check of the whole configuration ---"
dnsmasq --test --conf-file=/conf/main.conf || exit 1

dnsmasq --conf-file=/conf/stub.conf --pid-file=/run/stub.pid
dnsmasq --conf-file=/conf/main.conf --pid-file=/run/main.pid
for _ in $(seq 20); do
  dig +tries=1 +time=1 @127.0.0.1 -p 5353 control.example >/dev/null 2>&1 && break
  sleep 0.2
done

status_of() {
  dig +tries=1 +time=2 @127.0.0.1 -p 5353 "$1" 2>/dev/null \
    | grep -oP "status: \K[A-Z]+" | head -1
}

fails=0
ask() {  # name, expected status, what it demonstrates
  local got; got=$(status_of "$1")
  if [ "$got" = "$2" ]; then
    printf "  PASS  %-26s %-9s  %s\n" "$1" "$got" "$3"
  else
    printf "  FAIL  %-26s got %-9s want %-9s  %s\n" "$1" "${got:-none}" "$2" "$3"
    fails=$((fails+1))
  fi
}

echo "--- behaviour ---"
ask ads.example          NXDOMAIN "blocked apex"
ask deep.sub.ads.example NXDOMAIN "blocked subdomain, no wildcard in the config"
ask tracker.test         NXDOMAIN "second blocked domain"
ask good.ads.example     NOERROR  "allowed inside a blocked parent"
ask control.example      NOERROR  "unrelated name still resolves"

echo "--- the allowed name resolves via the standard servers ---"
answer=$(dig +short +tries=1 +time=2 @127.0.0.1 -p 5353 good.ads.example)
if [ "$answer" = "192.0.2.10" ]; then
  echo "  PASS  good.ads.example -> $answer (via the standard servers, no"
  echo "        resolver address in the generated file)"
else
  echo "  FAIL  good.ads.example -> ${answer:-nothing}, wanted 192.0.2.10"
  fails=$((fails+1))
fi

echo
if [ "$fails" -eq 0 ]; then echo "integration: all checks passed"; else
  echo "integration: $fails check(s) failed"; fi
exit "$fails"
EOF

versions=("$@")
[ ${#versions[@]} -eq 0 ] && versions=(2.90 2.91)

overall=0
for version in "${versions[@]}"; do
  echo
  echo "======== dnsmasq $version ========"
  "$RUNTIME" run --rm \
    -e "DNSMASQ_VERSION=$version" \
    -v "$WORK/conf:/conf:ro,Z" \
    -v "$WORK/blocklist:/blocklist:ro,Z" \
    "$IMAGE" bash /conf/run.sh
  rc=$?
  [ $rc -ne 0 ] && overall=$rc
done
echo
[ $overall -eq 0 ] && echo "integration: every version passed" \
                   || echo "integration: at least one version failed"
exit $overall
