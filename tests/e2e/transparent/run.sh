#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# CI must run this test; a skip there would hide a regression.
skip() {
  echo "SKIP transparent netns integration: $1"
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    exit 1
  fi
  exit 0
}
for cmd in unshare nsenter ip python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    skip "$cmd unavailable"
  fi
done
if [[ ! -x build/qsr_dataplane_tests || ! -x build/quic-sni-router ]]; then
  skip "build/ binaries missing (run make build first)"
fi
# Fresh user, network and mount namespaces: unprivileged, and every link,
# address, rule, nft table and /etc/hosts override disappears with them
# instead of touching the host.
if ! unshare -rnm true 2>/dev/null; then
  skip "cannot create user, network and mount namespaces"
fi
set +e
QSR_TRANSPARENT_NETNS=1 unshare -rnm sh -c 'ip link set lo up && exec python3 tests/e2e/transparent/netns.py "$1" "$2"' \
  sh "$PWD/build/qsr_dataplane_tests" "$PWD/build/quic-sni-router"
status=$?
set -e
if [[ "$status" -eq 77 ]]; then
  skip "veth or address setup not permitted"
fi
exit "$status"
